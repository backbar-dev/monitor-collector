package sources

import "testing"

func TestDeclarationRepeatedKeyRefused(t *testing.T) {
	good := `{"schema":1,"name":"monitor","data_class":"none","outbound":["api.outside-service.test"],"smtp":"","roles":[],"card_roles":[],"members":[],"public":[{"path":"/","reason":"r"}],"webhooks":[]}`
	if d := ParseDeclaration(good, false, "monitor"); d.Status != "declared" {
		t.Fatalf("good label: %+v", d)
	}
	for name, raw := range map[string]string{
		"data_class twice": `{"schema":1,"name":"monitor","data_class":"health","data_class":"none","outbound":[]}`,
		"nested key twice": `{"schema":1,"name":"monitor","data_class":"none","outbound":[],"public":[{"path":"/","path":"/x","reason":"r"}]}`,
		"name twice":       `{"schema":1,"name":"other","name":"monitor","data_class":"none","outbound":[]}`,
	} {
		if d := ParseDeclaration(raw, false, "monitor"); d.Status != "refused" || d.DataClass != "" {
			t.Errorf("%s: %+v", name, d)
		}
	}
	// A repeated string value, or one key in two objects, is not a repeat.
	ok := `{"schema":1,"name":"monitor","data_class":"none","outbound":["a.example.test","b.example.test"],"public":[{"path":"/","reason":"r"},{"path":"/y","reason":"r"}]}`
	if d := ParseDeclaration(ok, false, "monitor"); d.Status != "declared" {
		t.Errorf("keys in separate objects: %+v", d)
	}
}
