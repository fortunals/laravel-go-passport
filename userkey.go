package passport

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
)

// UserKey is a type a user's ID may have: an integer, or text, such as a
// UUID or a ULID, which needs [Config.TextUserIDs].
type UserKey interface {
	~string | ~int | ~int8 | ~int16 | ~int32 | ~int64 | ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64
}

// userKey returns id as auth.ID gives it, which is how Passport holds it.
func userKey[K UserKey](id K) string {
	value := reflect.ValueOf(id)
	switch {
	case value.Kind() == reflect.String:
		return value.String()
	case value.CanInt():
		return strconv.FormatInt(value.Int(), 10)
	default:
		return strconv.FormatUint(value.Uint(), 10)
	}
}

// checkUserID refuses an ID the OAuth tables can't keep: an empty one, or one
// that isn't an integer while the user_id columns are big integers.
func (c *Config) checkUserID(id string) error {
	if id == "" {
		return errors.New("passport: the user has no ID")
	}
	if c.TextUserIDs {
		return nil
	}
	if _, err := strconv.ParseInt(id, 10, 64); err != nil {
		return fmt.Errorf("passport: the user's ID %q isn't an integer, which the oauth tables need unless Config.TextUserIDs is set", id)
	}

	return nil
}
