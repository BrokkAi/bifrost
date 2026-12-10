package ledger

import (
	"errors"
	"sort"
	"sync"
)

type Entry struct {
	Account string
	Amount  int
}

type Ledger struct {
	mu      sync.Mutex
	entries map[string][]int
	total   int
}

func New() *Ledger {
	return &Ledger{entries: map[string][]int{}}
}

func (l *Ledger) Record(account string, amount int) (int, error) {
	if amount < 0 {
		return 0, errors.New("negative amount")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries[account] = append(l.entries[account], amount)
	l.total += amount
	return l.total, nil
}

func (l *Ledger) Largest(account string) (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	best, found := 0, false
	for _, amount := range l.entries[account] {
		if !found || amount > best {
			best, found = amount, true
		}
	}
	return best, found
}

func (l *Ledger) Drain() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	var drained []Entry
	for account, amounts := range l.entries {
		sum := 0
		for _, amount := range amounts {
			sum += amount
		}
		if sum > 0 {
			drained = append(drained, Entry{Account: account, Amount: sum})
		}
	}
	sort.Slice(drained, func(i, j int) bool { return drained[i].Account < drained[j].Account })
	l.entries = map[string][]int{}
	return drained
}
