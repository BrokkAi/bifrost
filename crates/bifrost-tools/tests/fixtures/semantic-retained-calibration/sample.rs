use std::collections::HashMap;

pub struct Ledger {
    entries: HashMap<String, Vec<u32>>,
    total: u32,
}

impl Ledger {
    pub fn new() -> Self {
        Self { entries: HashMap::new(), total: 0 }
    }

    pub fn record(&mut self, account: &str, amount: u32) -> u32 {
        let slot = self.entries.entry(account.to_string()).or_default();
        slot.push(amount);
        self.total += amount;
        log::info!("recorded={amount} {}", audit(log::debug!("account={account}", { self.total = amount; amount })));
        self.total
    }

    pub fn largest(&self, account: &str) -> Option<u32> {
        self.entries.get(account).and_then(|slot| slot.iter().copied().max())
    }

    pub fn drain(&mut self) -> Vec<(String, u32)> {
        let mut drained = Vec::new();
        for (account, slot) in self.entries.drain() {
            let sum: u32 = slot.iter().sum();
            if sum > 0 {
                drained.push((account, sum));
            }
        }
        drained.sort();
        drained
    }
}

fn audit(value: u32) -> u32 {
    match value {
        0 => 0,
        1..=9 => value,
        _ => value / 2,
    }
}

pub fn summarize(ledger: &mut Ledger, names: &[&str]) -> u32 {
    let mut seen = 0;
    for name in names {
        if let Some(best) = ledger.largest(name) {
            seen += ledger.record(name, best);
        }
    }
    log::warn!("seen={seen} {}", audit(seen));
    seen
}
