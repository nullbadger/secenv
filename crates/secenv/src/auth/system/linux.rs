//! Current-user authentication on Linux.
//!
//! The caller gets success or failure. A password, when the stack asks for
//! one, is read from the terminal and is not accepted on stdin.
//!
//! libpam is loaded at runtime. Release builds are cross-compiled with zig and
//! cannot run pam-sys's bindgen or link a Linux PAM library.

use {
    super::Reason,
    crate::process::Host,
    anyhow::{Context, Result},
    std::{
        ffi::{CStr, CString},
        fs::OpenOptions,
        io::{BufRead, BufReader, Write},
        os::raw::{c_char, c_int, c_void},
        panic::AssertUnwindSafe,
    },
    zeroize::Zeroize,
};

/// The `sudo` service is used because distributions commonly attach both
/// `pam_unix` and `pam_fprintd` there. Fingerprint is offered only when that
/// stack is configured for it.
const SERVICE: &str = "sudo";
const PAM_LIBRARY: &str = "libpam.so.0";

/// Linux-PAM `_pam_types.h`.
const PAM_SUCCESS: c_int = 0;
const PAM_BUF_ERR: c_int = 5;
const PAM_CONV_ERR: c_int = 19;
const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_PROMPT_ECHO_ON: c_int = 2;
const PAM_ERROR_MSG: c_int = 3;
const PAM_TEXT_INFO: c_int = 4;
const PAM_DISALLOW_NULL_AUTHTOK: c_int = 0x0001;

type PamStart = unsafe extern "C" fn(*const c_char, *const c_char, *const PamConv, *mut *mut PamHandle) -> c_int;
type PamAuthenticate = unsafe extern "C" fn(*mut PamHandle, c_int) -> c_int;
type PamAcctMgmt = unsafe extern "C" fn(*mut PamHandle, c_int) -> c_int;
type PamEnd = unsafe extern "C" fn(*mut PamHandle, c_int) -> c_int;
type PamStrerror = unsafe extern "C" fn(*mut PamHandle, c_int) -> *const c_char;

enum PamHandle {}

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

#[repr(C)]
struct PamConv {
    conv: Option<unsafe extern "C" fn(c_int, *mut *const PamMessage, *mut *mut PamResponse, *mut c_void) -> c_int>,
    appdata_ptr: *mut c_void,
}

/// The system PAM library.
pub(super) struct Pam {
    library: libloading::Library,
}

impl Pam {
    /// Authenticate the current user through the system PAM stack. This does not
    /// open a login session.
    pub(super) fn authenticate_user(reason: &Reason) -> Result<()> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .context("System authentication requires a terminal")?;
        let username = whoami::fallible::username().context("Failed to resolve the current user")?;
        Host::report(format_args!("secenv is trying to {}", reason.as_str()));
        Self::open()?.authenticate(&username)
    }

    fn open() -> Result<Self> {
        // SAFETY: loading a library runs its initializers. libpam is the system's own
        // library, found by its soname through the loader's default search path.
        let library = unsafe { libloading::Library::new(PAM_LIBRARY) }
            .with_context(|| format!("System authentication requires {PAM_LIBRARY}"))?;
        Ok(Self { library })
    }

    fn authenticate(&self, username: &str) -> Result<()> {
        let start = self.symbol::<PamStart>(b"pam_start\0")?;
        let authenticate = self.symbol::<PamAuthenticate>(b"pam_authenticate\0")?;
        let acct_mgmt = self.symbol::<PamAcctMgmt>(b"pam_acct_mgmt\0")?;
        let end = self.symbol::<PamEnd>(b"pam_end\0")?;
        let strerror = self.symbol::<PamStrerror>(b"pam_strerror\0")?;

        let service = CString::new(SERVICE).context("PAM service name is not a C string")?;
        let user = CString::new(username).context("Current user name is not a C string")?;
        let conversation = Conversation {
            username: username.to_owned(),
        };
        let conv = PamConv {
            conv: Some(Conversation::converse),
            appdata_ptr: (&conversation as *const Conversation).cast_mut().cast(),
        };
        let mut handle = std::ptr::null_mut();
        // SAFETY: the strings are NUL-terminated, and they, `conv`, and `conversation`
        // live until after `pam_end` below. `handle` is a valid place for the result.
        let started = unsafe { start(service.as_ptr(), user.as_ptr(), &conv, &mut handle) };
        if started != PAM_SUCCESS {
            anyhow::bail!(
                "Failed to start system authentication: {}",
                Self::explain(&strerror, handle, started)
            );
        }

        // SAFETY: `handle` came from a successful `pam_start` and was not ended.
        let authenticated = unsafe { authenticate(handle, PAM_DISALLOW_NULL_AUTHTOK) };
        if authenticated != PAM_SUCCESS {
            let message = Self::explain(&strerror, handle, authenticated);
            // SAFETY: `handle` is live and is not used after this call.
            unsafe { end(handle, authenticated) };
            anyhow::bail!("System authentication failed: {message}");
        }
        // SAFETY: `handle` is live, as above.
        let accounted = unsafe { acct_mgmt(handle, PAM_DISALLOW_NULL_AUTHTOK) };
        let message = Self::explain(&strerror, handle, accounted);
        // SAFETY: `handle` is live and is not used after this call.
        unsafe { end(handle, accounted) };
        if accounted != PAM_SUCCESS {
            anyhow::bail!("System authentication rejected the current account: {message}");
        }
        Ok(())
    }

    fn symbol<T>(&self, name: &[u8]) -> Result<libloading::Symbol<'_, T>> {
        // SAFETY: every caller names a libpam function together with its C signature
        // from `security/pam_appl.h`.
        unsafe { self.library.get(name) }.with_context(|| {
            format!(
                "System authentication library {PAM_LIBRARY} is missing {}",
                String::from_utf8_lossy(name).trim_end_matches('\0')
            )
        })
    }

    fn explain(strerror: &libloading::Symbol<'_, PamStrerror>, handle: *mut PamHandle, status: c_int) -> String {
        // SAFETY: `pam_strerror` accepts any status, and a handle that is live or null.
        let message = unsafe { strerror(handle, status) };
        if message.is_null() {
            return format!("PAM error {status}");
        }
        // SAFETY: a non-null result is a NUL-terminated string owned by libpam.
        unsafe { CStr::from_ptr(message) }.to_string_lossy().into_owned()
    }
}

/// The answers this process gives to the PAM stack.
struct Conversation {
    username: String,
}

impl Conversation {
    /// The PAM conversation callback. A panic must not cross into libpam, so it
    /// becomes a conversation error.
    ///
    /// # Safety
    ///
    /// Only libpam may call this, with the arguments of a conversation function:
    /// see [`Self::answer`].
    unsafe extern "C" fn converse(
        num_msg: c_int,
        messages: *mut *const PamMessage,
        responses: *mut *mut PamResponse,
        appdata: *mut c_void,
    ) -> c_int {
        // SAFETY: the arguments are passed on unchanged. `answer` checks each of them.
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| unsafe {
            Self::answer(num_msg, messages, responses, appdata)
        }));
        result.unwrap_or(PAM_CONV_ERR)
    }

    /// # Safety
    ///
    /// `messages` must point to `num_msg` message pointers, `responses` to a place
    /// for one pointer, and `appdata` to the `Conversation` given to `pam_start`,
    /// as libpam guarantees for its conversation function.
    unsafe fn answer(
        num_msg: c_int,
        messages: *mut *const PamMessage,
        responses: *mut *mut PamResponse,
        appdata: *mut c_void,
    ) -> c_int {
        if num_msg <= 0 || messages.is_null() || responses.is_null() || appdata.is_null() {
            return PAM_CONV_ERR;
        }
        // SAFETY: `appdata` is the pointer given to `pam_start`, and that value
        // outlives the PAM transaction.
        let conversation = unsafe { &*(appdata as *const Conversation) };
        let count = num_msg as usize;
        // SAFETY: `calloc` returns zeroed memory for `count` responses, or null. libpam
        // frees the array with `free`.
        let allocated = unsafe { libc::calloc(count, std::mem::size_of::<PamResponse>()) }.cast::<PamResponse>();
        if allocated.is_null() {
            return PAM_BUF_ERR;
        }
        for index in 0..count {
            // SAFETY: `index` is below `num_msg`, the length of the array.
            let message = unsafe { *messages.add(index) };
            if message.is_null() {
                Self::free_responses(allocated, index);
                return PAM_CONV_ERR;
            }
            // SAFETY: the pointer is not null, and libpam keeps the message alive for
            // the duration of this call.
            let message = unsafe { &*message };
            let reply = match message.msg_style {
                | PAM_PROMPT_ECHO_ON => conversation.prompt(message.msg, false),
                | PAM_PROMPT_ECHO_OFF => conversation.prompt(message.msg, true),
                | PAM_ERROR_MSG | PAM_TEXT_INFO => {
                    if !message.msg.is_null() {
                        // SAFETY: a non-null message text is a NUL-terminated string.
                        let text = unsafe { CStr::from_ptr(message.msg) }.to_string_lossy();
                        Host::report(format_args!("{text}"));
                    }
                    Ok(std::ptr::null_mut())
                },
                | _ => Err(PAM_CONV_ERR),
            };
            match reply {
                // SAFETY: `index` is below `count`, the length of `allocated`.
                | Ok(resp) => unsafe {
                    (*allocated.add(index)).resp = resp;
                    (*allocated.add(index)).resp_retcode = 0;
                },
                | Err(code) => {
                    Self::free_responses(allocated, index);
                    return code;
                },
            }
        }
        // SAFETY: `responses` is not null and is a valid place for one pointer.
        unsafe { *responses = allocated };
        PAM_SUCCESS
    }

    fn prompt(&self, prompt: *const c_char, hidden: bool) -> Result<*mut c_char, c_int> {
        if prompt.is_null() {
            return Err(PAM_CONV_ERR);
        }
        // SAFETY: a non-null prompt is a NUL-terminated string that libpam keeps alive
        // for the duration of the conversation call.
        let prompt = unsafe { CStr::from_ptr(prompt) }.to_string_lossy();
        if !hidden && Self::is_username_prompt(&prompt) {
            return Self::reply(&self.username);
        }
        if hidden {
            let value = Host::ask_secret(prompt.as_ref()).map_err(|_| PAM_CONV_ERR)?;
            return Self::reply(&value);
        }
        // A prompt that cannot be shown is not a reason to panic inside libpam.
        let mut stderr = std::io::stderr().lock();
        let _ = write!(stderr, "{prompt}").and_then(|()| stderr.flush());
        drop(stderr);
        let tty = OpenOptions::new()
            .read(true)
            .open("/dev/tty")
            .map_err(|_| PAM_CONV_ERR)?;
        let mut line = String::new();
        let read = BufReader::new(tty).read_line(&mut line);
        let reply = read
            .map_err(|_| PAM_CONV_ERR)
            .and_then(|_| Self::reply(line.trim_end_matches(['\n', '\r'])));
        line.zeroize();
        reply
    }

    /// A copy of `value` in memory from `malloc`, which is what libpam frees a
    /// response with.
    fn reply(value: &str) -> Result<*mut c_char, c_int> {
        let text = CString::new(value).map_err(|_| PAM_CONV_ERR)?;
        // SAFETY: `text` is a NUL-terminated string that lives until the end of this
        // function. `strdup` copies it.
        let copy = unsafe { libc::strdup(text.as_ptr()) };
        text.into_bytes().zeroize();
        if copy.is_null() {
            Err(PAM_BUF_ERR)
        } else {
            Ok(copy)
        }
    }

    /// Wipe and free the first `count` replies and the array. libpam never saw them.
    fn free_responses(responses: *mut PamResponse, count: usize) {
        if responses.is_null() {
            return;
        }
        for index in 0..count {
            // SAFETY: `index` is below the number of entries that were filled in.
            let resp = unsafe { (*responses.add(index)).resp };
            if !resp.is_null() {
                // SAFETY: `resp` came from `strdup` in `reply`, so it is a NUL-terminated
                // string from `malloc` that nothing else refers to.
                unsafe {
                    std::ptr::write_bytes(resp, 0, libc::strlen(resp));
                    libc::free(resp.cast());
                }
            }
        }
        // SAFETY: the array came from `calloc` in `answer` and was not handed to libpam.
        unsafe { libc::free(responses.cast()) };
    }

    fn is_username_prompt(prompt: &str) -> bool {
        let prompt = prompt.to_ascii_lowercase();
        prompt.contains("login") || prompt.contains("username") || prompt.contains("user name")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_prompts_are_not_asked_again() {
        assert!(Conversation::is_username_prompt("login: "));
        assert!(Conversation::is_username_prompt("Username: "));
        assert!(!Conversation::is_username_prompt("Password: "));
    }

    /// libpam frees a reply with `free`, so a reply is memory from `malloc`.
    #[test]
    fn a_reply_is_a_c_string_that_free_can_release() {
        let reply = Conversation::reply("current-user").unwrap();
        // SAFETY: `reply` is a NUL-terminated string from `strdup`.
        assert_eq!(unsafe { CStr::from_ptr(reply) }.to_bytes(), b"current-user");
        // SAFETY: an array of one response from `calloc`, as `answer` builds it.
        let responses = unsafe { libc::calloc(1, std::mem::size_of::<PamResponse>()) }.cast::<PamResponse>();
        assert!(!responses.is_null());
        // SAFETY: the array has one entry.
        unsafe { (*responses).resp = reply };
        Conversation::free_responses(responses, 1);

        assert_eq!(Conversation::reply("with\0nul"), Err(PAM_CONV_ERR));
    }
}
