from collections import defaultdict


class Ledger:
    def __init__(self):
        self.entries = defaultdict(list)
        self.total = 0

    def record(self, account, amount):
        if amount < 0:
            raise ValueError("negative amount")
        self.entries[account].append(amount)
        self.total += amount
        return self.total

    def largest(self, account):
        amounts = self.entries.get(account)
        return max(amounts) if amounts else None

    def drain(self):
        drained = []
        for account, amounts in sorted(self.entries.items()):
            total = sum(amounts)
            if total > 0:
                drained.append((account, total))
        self.entries.clear()
        return drained


def summarize(ledger, names):
    seen = 0
    for name in names:
        best = ledger.largest(name)
        if best is not None:
            seen += ledger.record(name, best)
    return {name: ledger.largest(name) for name in names}, seen
