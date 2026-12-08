use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use pingwaf_proto::WafAutoBan;

// Counters are reached only after a real WAF block. Bound both the number of
// sources and the timestamps stored per source (the validated threshold).
const MAX_SOURCES: usize = 32_768;
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);

struct Counter {
    policy: WafAutoBan,
    hits: VecDeque<Instant>,
}

#[derive(Default)]
pub(super) struct AutoBanCounters {
    sources: HashMap<String, Counter>,
    last_sweep: Option<Instant>,
}

impl AutoBanCounters {
    pub(super) fn record(
        &mut self,
        key: &str,
        policy: WafAutoBan,
        now: Instant,
    ) -> bool {
        if policy.threshold == 1 {
            return true;
        }
        if self
            .last_sweep
            .is_none_or(|last| now.duration_since(last) >= SWEEP_INTERVAL)
        {
            self.sources.retain(|_, counter| {
                counter.hits.back().is_some_and(|last| {
                    now.duration_since(*last)
                        < Duration::from_secs(counter.policy.window_secs.into())
                })
            });
            self.last_sweep = Some(now);
        }
        if self.sources.len() >= MAX_SOURCES && !self.sources.contains_key(key)
        {
            return false;
        }
        let counter =
            self.sources
                .entry(key.to_owned())
                .or_insert_with(|| Counter {
                    policy,
                    hits: VecDeque::new(),
                });
        if counter.policy != policy {
            counter.hits.clear();
            counter.policy = policy;
        }
        let window = Duration::from_secs(policy.window_secs.into());
        while counter
            .hits
            .front()
            .is_some_and(|hit| now.duration_since(*hit) >= window)
        {
            counter.hits.pop_front();
        }
        counter.hits.push_back(now);
        if counter.hits.len() < policy.threshold as usize {
            return false;
        }
        self.sources.remove(key);
        true
    }

    pub(super) fn forget(&mut self, key: &str) {
        self.sources.remove(key);
    }

    pub(super) fn clear_site(&mut self, site_id: &str) {
        let prefix = format!("{site_id}:");
        self.sources.retain(|key, _| !key.starts_with(&prefix));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_a_rolling_window_and_resets_after_trigger() {
        let mut counters = AutoBanCounters::default();
        let policy = WafAutoBan {
            enabled: true,
            threshold: 2,
            window_secs: 10,
            ..WafAutoBan::RECOMMENDED
        };
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        assert!(!counters.record("site:ip", policy, at(0)));
        assert!(!counters.record("site:ip", policy, at(10)));
        assert!(counters.record("site:ip", policy, at(11)));
        assert!(!counters.record("site:ip", policy, at(12)));
        counters.forget("site:ip");
        assert!(!counters.record("site:ip", policy, at(13)));
    }
}
