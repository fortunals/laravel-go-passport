package passport

import "testing"

func TestTextKeyFollowsTheUserModelsID(t *testing.T) {
	type integerUser struct{ ID int64 }
	type unsignedUser struct{ ID uint }
	type uuidUser struct{ ID string }
	type noIDUser struct{ Email string }

	for name, got := range map[string]bool{
		"int64":  textKey[integerUser](),
		"uint":   textKey[unsignedUser](),
		"string": textKey[uuidUser](),
		"no ID":  textKey[noIDUser](),
	} {
		want := name == "string"
		if got != want {
			t.Errorf("textKey for an ID of %s = %v, want %v", name, got, want)
		}
	}
}
