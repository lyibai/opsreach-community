package ticket

import (
	"testing"
	"time"
)

func TestTicket(t *testing.T) {
	c := Claims{SID: "s", Role: "view", Exp: time.Now().Unix() + 60}
	tk := Sign("k", c)
	if g, err := Verify("k", tk); err != nil || g.SID != "s" {
		t.Fatal(err)
	}
	if _, err := Verify("k2", tk); err == nil {
		t.Fatal("wrong key accepted")
	}
	if _, err := Verify("", tk); err == nil {
		t.Fatal("empty key accepted")
	}
	if _, err := Verify("k", "A"+tk); err == nil {
		t.Fatal("tampered accepted")
	}
	c.Exp = 1
	if _, err := Verify("k", Sign("k", c)); err == nil {
		t.Fatal("expired accepted")
	}
}
