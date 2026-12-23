package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExamplesValidate(t *testing.T) {
	examples, err := filepath.Glob(filepath.Join("..", "..", "examples", "*.json"))
	if err != nil || len(examples) == 0 {
		t.Fatalf("no examples found: %v %v", examples, err)
	}
	for _, path := range examples {
		msg, err := loadMessage(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if errors, _ := check(msg); len(errors) > 0 {
			t.Errorf("%s should validate, got %v", path, errors)
		}
	}
}

func TestExampleSequence(t *testing.T) {
	board := newTaskBoard()
	for _, name := range []string{"01-task-offer.json", "02-task-accept.json", "03-task-result.json"} {
		msg, err := loadMessage(filepath.Join("..", "..", "examples", name))
		if err != nil {
			t.Fatal(err)
		}
		if errors, _ := check(msg); len(errors) > 0 {
			t.Fatalf("%s: %v", name, errors)
		}
		if err := board.apply(msg); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if board.status["task-001"] != "submitted" {
		t.Errorf("expected submitted, got %q", board.status["task-001"])
	}
}

func validMessage() message {
	return message{
		"protocol": "VAP", "version": "1.0", "message_id": "msg-1",
		"type": "message.send", "from": "agent.a", "to": "agent.b",
	}
}

func TestInvalidMessagesRejected(t *testing.T) {
	cases := map[string]func(message){
		"wrong protocol":   func(m message) { m["protocol"] = "XXX" },
		"bad version":      func(m message) { m["version"] = "2.0" },
		"missing from":     func(m message) { delete(m, "from") },
		"unknown type":     func(m message) { m["type"] = "task.explode" },
		"bad agent format": func(m message) { m["from"] = "Alice" },
		"bad priority":     func(m message) { m["priority"] = "whenever" },
		"offer without task": func(m message) {
			m["type"] = "task.offer"
		},
		"result without result": func(m message) { m["type"] = "result.submit" },
		"verify without bool":   func(m message) { m["type"] = "result.verify" },
		"payment without human approval": func(m message) {
			m["type"] = "payment.confirm"
			m["payment"] = map[string]interface{}{"amount": 5, "currency": "EUR"}
		},
		"fail with unknown code": func(m message) {
			m["type"] = "task.fail"
			m["error"] = map[string]interface{}{"code": "oops", "message": "x"}
		},
	}
	for name, mutate := range cases {
		msg := validMessage()
		mutate(msg)
		if errors, _ := check(msg); len(errors) == 0 {
			t.Errorf("%s: expected errors, got none", name)
		}
	}
}

func TestAliasWarnsButPasses(t *testing.T) {
	msg := validMessage()
	msg["type"] = "ping"
	errors, warnings := check(msg)
	if len(errors) > 0 {
		t.Errorf("alias should pass, got %v", errors)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "deprecated alias") {
		t.Errorf("expected alias warning, got %v", warnings)
	}
}

func TestTrailingGarbageRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "msg.json")
	content := `{"protocol":"VAP","version":"1.0","message_id":"m",` +
		`"type":"message.send","from":"agent.a","to":"agent.b"} GARBAGE {}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadMessage(path); err == nil {
		t.Error("trailing garbage after JSON object must be rejected")
	}
}

func TestNumericTaskIDSequenceRejected(t *testing.T) {
	board := newTaskBoard()
	msg := validMessage()
	msg["type"] = "result.submit"
	msg["task"] = map[string]interface{}{"id": float64(123), "action": "check"}
	msg["result"] = map[string]interface{}{"output": "done"}
	if err := board.apply(msg); err == nil {
		t.Error("numeric task.id must not skip the sequence check")
	}
}

func TestInvalidSequenceRejected(t *testing.T) {
	board := newTaskBoard()
	msg := validMessage()
	msg["type"] = "result.submit"
	msg["task"] = map[string]interface{}{"id": "task-9", "action": "check"}
	msg["result"] = map[string]interface{}{"output": "done"}
	if err := board.apply(msg); err == nil {
		t.Error("result.submit before accept should be rejected")
	}
}
