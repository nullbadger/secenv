//! Current-user authentication on macOS.
//!
//! The caller gets success or failure. The account password never enters this
//! process.

use {
    super::Reason,
    anyhow::Result,
    block2::RcBlock,
    objc2::{rc::Retained, runtime::Bool},
    objc2_foundation::{NSDate, NSDefaultRunLoopMode, NSError, NSInteger, NSRunLoop, NSString},
    objc2_local_authentication::{
        kLAErrorAuthenticationFailed, kLAErrorBiometryLockout, kLAErrorNotInteractive, kLAErrorPasscodeNotSet,
        kLAErrorSystemCancel, kLAErrorUserCancel, kLAErrorUserFallback, LAContext, LACredentialType, LAPolicy,
    },
    std::{
        sync::mpsc,
        time::{Duration, Instant},
    },
};

/// Current user only: Touch ID or that user's password. The biometrics-only
/// policy is not used, because choosing Enter Password must switch to the
/// password instead of failing.
const POLICY: LAPolicy = LAPolicy::DeviceOwnerAuthentication;

/// One system authentication dialog. It must be used on the process main thread.
pub(super) struct Prompt {
    context: Retained<LAContext>,
}

/// What the dialog reported.
enum Answer {
    Authenticated,
    /// With the LocalAuthentication error code, when there was one.
    Refused(Option<NSInteger>),
}

impl Answer {
    fn into_result(self) -> Result<()> {
        match self {
            | Self::Authenticated => Ok(()),
            | Self::Refused(Some(code)) => Err(Prompt::error_from_code(code)),
            | Self::Refused(None) => anyhow::bail!("System authentication did not succeed"),
        }
    }
}

impl Prompt {
    /// A dialog that asks the person. No credential is supplied to it, so the
    /// framework shows its own password field, and a recent unlock of the screen
    /// is not reused.
    pub(super) fn new() -> Result<Self> {
        Self::configured(false)
    }

    fn configured(interaction_not_allowed: bool) -> Result<Self> {
        // SAFETY: `LAContext::new` has no inputs. The context is retained until
        // this value is dropped, which is after the evaluation has finished.
        let context = unsafe { LAContext::new() };
        // SAFETY: the context is a live LAContext, and every argument is a value or
        // an object that outlives the call.
        unsafe {
            context.setTouchIDAuthenticationAllowableReuseDuration(0.0);
            context.setInteractionNotAllowed(interaction_not_allowed);
            context.setLocalizedFallbackTitle(Some(&*NSString::from_str("Enter Password")));
            for credential_type in [LACredentialType::ApplicationPassword, LACredentialType::SmartCardPIN] {
                context.setCredential_type(None, credential_type);
                if context.isCredentialSet(credential_type) {
                    anyhow::bail!("System check refused to start with an injected credential");
                }
            }
        }
        Ok(Self { context })
    }

    pub(super) fn authenticate(&self, reason: &Reason) -> Result<()> {
        self.ensure_evaluable()?;
        // Wait for the person. A timeout here would abandon a system prompt they may
        // still be answering.
        self.evaluate(reason.as_str(), None)
    }

    fn ensure_evaluable(&self) -> Result<()> {
        // SAFETY: `canEvaluatePolicy` does not prompt. The error is retained by the
        // binding.
        match unsafe { self.context.canEvaluatePolicy_error(POLICY) } {
            | Ok(()) => Ok(()),
            | Err(error) => Err(Self::error_from_code(error.code())),
        }
    }

    fn evaluate(&self, reason: &str, timeout: Option<Duration>) -> Result<()> {
        let reason = NSString::from_str(reason);
        let (sender, receiver) = mpsc::channel();
        let reply = RcBlock::new(move |success: Bool, error: *mut NSError| {
            let answer = if success.as_bool() {
                Answer::Authenticated
            } else if error.is_null() {
                Answer::Refused(None)
            } else {
                // SAFETY: LocalAuthentication passes a valid error object for the
                // duration of this callback.
                Answer::Refused(Some(unsafe { &*error }.code()))
            };
            let _ = sender.send(answer);
        });

        // SAFETY: the reply captures only a Send channel. Context and block stay alive
        // until the callback is received, which is what keeps the evaluation from
        // being cancelled.
        unsafe {
            self.context
                .evaluatePolicy_localizedReason_reply(POLICY, &reason, &reply);
        }

        let started = Instant::now();
        let run_loop = NSRunLoop::currentRunLoop();
        loop {
            if let Ok(answer) = receiver.try_recv() {
                return answer.into_result();
            }
            if timeout.is_some_and(|timeout| started.elapsed() >= timeout) {
                // SAFETY: invalidating a live context cancels the prompt instead of
                // treating the wait as success.
                unsafe { self.context.invalidate() };
                anyhow::bail!("System authentication timed out before a human completed it");
            }
            let until = NSDate::dateWithTimeIntervalSinceNow(0.05);
            // SAFETY: the default run-loop mode is a process-lifetime framework constant.
            let mode = unsafe { NSDefaultRunLoopMode };
            run_loop.runMode_beforeDate(mode, &until);
        }
    }

    fn error_from_code(code: NSInteger) -> anyhow::Error {
        let message = match code {
            | code if code == kLAErrorUserCancel as NSInteger => "System authentication was cancelled",
            | code if code == kLAErrorAuthenticationFailed as NSInteger => "System authentication failed",
            | code if code == kLAErrorPasscodeNotSet as NSInteger => {
                "The current user has no password, so system authentication cannot be performed"
            },
            | code if code == kLAErrorNotInteractive as NSInteger => {
                "System authentication requires an interactive prompt"
            },
            | code if code == kLAErrorSystemCancel as NSInteger => "System authentication was cancelled by macOS",
            | code if code == kLAErrorUserFallback as NSInteger => {
                "System authentication did not accept the current user's password prompt"
            },
            | code if code == kLAErrorBiometryLockout as NSInteger => {
                "Touch ID is locked; enter the current user's password in the prompt and try again"
            },
            | code => return anyhow::anyhow!("System authentication failed ({code})"),
        };
        anyhow::anyhow!(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_policy_fails_closed_without_a_human_prompt() -> Result<()> {
        let prompt = Prompt::configured(true)?;
        let result = prompt.evaluate("unlock profile test", Some(Duration::from_secs(2)));

        assert!(
            result.is_err(),
            "system authentication succeeded without a human prompt: {result:?}"
        );
        Ok(())
    }

    #[test]
    fn authentication_errors_fail_closed_and_name_the_cause() {
        assert!(Prompt::error_from_code(kLAErrorUserCancel as NSInteger)
            .to_string()
            .contains("cancelled"));
        assert!(Prompt::error_from_code(kLAErrorNotInteractive as NSInteger)
            .to_string()
            .contains("interactive"));
        assert!(Prompt::error_from_code(kLAErrorBiometryLockout as NSInteger)
            .to_string()
            .contains("Touch ID"));
        assert!(Prompt::error_from_code(NSInteger::MAX).to_string().contains("failed"));
        assert!(Answer::Refused(None).into_result().is_err());
        assert!(Answer::Refused(Some(kLAErrorUserCancel as NSInteger))
            .into_result()
            .is_err());
        assert!(Answer::Authenticated.into_result().is_ok());
    }
}
