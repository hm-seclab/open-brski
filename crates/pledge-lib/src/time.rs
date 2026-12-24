use chrono::{DateTime, Utc};

/// The last known current time of a pledge without synchronized time: the created-on of the
/// agent-signed data from the last tPVR, advanced by the local monotonic clock
/// (draft-ietf-anima-brski-prm sections 7.1.2.1 and 7.2.2.2).
///
/// It lives only in memory; section 7.2.2.3 asks to persist it across reboots, which is left to
/// the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastKnownTime {
    created_on: DateTime<Utc>,
    received: std::time::Instant,
}

impl LastKnownTime {
    /// `created_on` is the current time as of now.
    pub fn new(created_on: DateTime<Utc>) -> Self {
        Self {
            created_on,
            received: std::time::Instant::now(),
        }
    }

    /// `created_on` advanced by the local time elapsed since it was received. The value comes
    /// from an unauthenticated trigger, so it may be the largest date there is: no overflow.
    pub fn now(&self) -> DateTime<Utc> {
        let elapsed = chrono::Duration::from_std(self.received.elapsed()).unwrap_or_default();
        self.created_on
            .checked_add_signed(elapsed)
            .unwrap_or(DateTime::<Utc>::MAX_UTC)
    }
}

/// The created-on for a pledge artifact: the clock with the `clock` feature, else the last known
/// time, which a tPVR must have set before.
pub(crate) fn created_on(last_known: Option<&LastKnownTime>) -> anyhow::Result<DateTime<Utc>> {
    #[cfg(feature = "clock")]
    {
        let _ = last_known;
        Ok(Utc::now())
    }
    #[cfg(not(feature = "clock"))]
    last_known
        .map(LastKnownTime::now)
        .ok_or_else(|| anyhow::anyhow!("no created-on without clock before a tPVR"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_known_time_advances() {
        let start: DateTime<Utc> = "2021-04-16T00:00:01Z".parse().unwrap();
        let time = LastKnownTime::new(start);
        std::thread::sleep(std::time::Duration::from_millis(20));
        let now = time.now();
        assert!(now >= start + chrono::Duration::milliseconds(20), "{now}");
        assert!(now < start + chrono::Duration::seconds(60), "{now}");
    }

    #[test]
    fn largest_date_does_not_overflow() {
        let time = LastKnownTime::new(DateTime::<Utc>::MAX_UTC);
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert_eq!(time.now(), DateTime::<Utc>::MAX_UTC);
    }
}
