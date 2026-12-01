package sandbox

import (
	"maps"
	"testing"
)

func TestSharedProjects(t *testing.T) {
	cases := []struct {
		disk  map[string]uint32
		names []string
		want  map[string]uint32
	}{
		{nil, []string{"a", "b"}, map[string]uint32{"a": 1, "b": 2}},
		{map[string]uint32{"a": 0, "b": 0}, []string{"b"}, map[string]uint32{"b": 1}},
		{map[string]uint32{"a": 3, "old": 1}, []string{"a", "b"}, map[string]uint32{"a": 3, "b": 2}},
		{map[string]uint32{"a": 2, "b": 2}, []string{"a", "b"}, map[string]uint32{"a": 2, "b": 1}},
		{map[string]uint32{"a": MinUID, "b": 1}, []string{"a"}, map[string]uint32{"a": 2}},
	}
	for _, c := range cases {
		got, err := sharedProjects(c.disk, c.names)
		if err != nil || !maps.Equal(got, c.want) {
			t.Errorf("%v %v: got %v %v, want %v", c.disk, c.names, got, err, c.want)
		}
	}
}
