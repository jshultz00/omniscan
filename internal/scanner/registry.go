package scanner

import "fmt"

var globalRegistry []Module

func Register(m Module) {
	globalRegistry = append(globalRegistry, m)
}

func All() []Module {
	out := make([]Module, len(globalRegistry))
	copy(out, globalRegistry)
	return out
}

func ByID(ids []string) ([]Module, error) {
	if len(ids) == 0 {
		return All(), nil
	}
	index := make(map[string]bool, len(ids))
	for _, id := range ids {
		index[id] = true
	}
	var out []Module
	for _, m := range globalRegistry {
		if index[m.ID()] {
			out = append(out, m)
		}
	}
	for _, id := range ids {
		found := false
		for _, m := range out {
			if m.ID() == id {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("no module registered for %s", id)
		}
	}
	return out, nil
}
