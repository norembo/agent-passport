package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Shared vectors with the Python tests (fixtures/task_id_vectors.json):
// Go and Python task.id validation must agree on every case.
func TestTaskIDVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "task_id_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			ID    interface{} `json:"id"`
			Valid bool        `json:"valid"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) < 100 {
		t.Fatalf("want >=100 vectors, got %d", len(doc.Cases))
	}
	for _, c := range doc.Cases {
		msg := validMessage()
		msg["type"] = "task.offer"
		msg["task"] = map[string]interface{}{"id": c.ID, "action": "check"}
		errors, _ := check(msg)
		if (len(errors) == 0) != c.Valid {
			t.Errorf("validate id=%#v: valid=%v errors=%v", c.ID, c.Valid, errors)
		}
		board := newTaskBoard()
		err := board.apply(msg)
		if (err == nil) != c.Valid {
			t.Errorf("sequence id=%#v: valid=%v err=%v", c.ID, c.Valid, err)
		}
	}
}

func TestTaskIDOnAnyTypeAndAbsent(t *testing.T) {
	msg := validMessage()
	msg["type"] = "task.accept"
	msg["task"] = map[string]interface{}{"id": float64(123), "action": "check"}
	if errors, _ := check(msg); len(errors) == 0 {
		t.Error("bad task.id on task.accept must be rejected")
	}
	msg["task"] = map[string]interface{}{"id": "task-1", "action": "check"}
	if errors, _ := check(msg); len(errors) != 0 {
		t.Errorf("valid task.id on task.accept must pass, got %v", errors)
	}
	board := newTaskBoard()
	if err := board.apply(validMessage()); err != nil {
		t.Errorf("message without task must be a no-op, got %v", err)
	}
}
