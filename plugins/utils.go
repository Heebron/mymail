package plugins

import (
	"strings"
	"time"
)

// safeTrimString check the type of v and if it is a string, trim any leading or trailing space and call the set func with it.
func safeTrimString(vRaw any, set func(s string)) {
	v, ok := vRaw.(string)
	if ok {
		set(strings.TrimSpace(v))
	}
}

func safeDurationFromString(vRaw any, set func(d time.Duration)) error {
	v, ok := vRaw.(string)
	if ok {
		d, err := time.ParseDuration(v)
		if err != nil {
			return err
		}
		set(d)
	}
	return nil
}
