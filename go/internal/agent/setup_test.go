package agent

import "testing"

func TestFromName(t *testing.T) {
	for n, w := range map[string][2]string{
		`C:\Users\a\Downloads\OpsReach-Setup-ops.example.com-ABCDE-FGHJK-MNPQR-23456.exe`: {"https://ops.example.com", "ABCDE-FGHJK-MNPQR-23456"},
		"OpsReach-Setup-a-b.example.com_8443-ABCDE-FGHJK-MNPQR-23456 (1).exe":             {"https://a-b.example.com:8443", "ABCDE-FGHJK-MNPQR-23456"},
	} {
		n = n[max(0, len(n)-200):]
		if i := lastSep(n); i >= 0 {
			n = n[i+1:]
		}
		if s, c, ok := FromName(n); !ok || s != w[0] || c != w[1] {
			t.Fatal(n, s, c)
		}
	}
	if _, _, ok := FromName("opsreach-agent.exe"); ok {
		t.Fatal("误识别")
	}
}
func lastSep(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '\\' || s[i] == '/' {
			return i
		}
	}
	return -1
}
