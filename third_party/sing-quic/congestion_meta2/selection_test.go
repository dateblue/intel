package congestion

import "testing"

func TestR52ControllerSelection(t *testing.T) {
	for _, name := range []string{"standard", "conservative", "aggressive", "bbr3", "bbrv3"} {
		p, err := ParseProfile(name)
		if err != nil {
			t.Fatal(name, err)
		}
		cc := NewBbrSenderWithProfile(1200, p)
		_, legacy := cc.(*bbrSender)
		if legacy == (name == "bbr3" || name == "bbrv3") || cc.GetCongestionWindow() <= 0 {
			t.Fatal(name, legacy)
		}
	}
	if _, err := ParseProfile("unsupported"); err == nil {
		t.Fatal("unknown profile accepted")
	}
}
