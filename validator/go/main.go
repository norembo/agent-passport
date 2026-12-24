// Command vap-validate is the Go port of validator/validate.py (issue #8):
// VAP message structure, agent identity, protocol version, task structure,
// unsupported types (aliases warn), state transitions (--sequence) and the
// payment human-approval rule. Exit code 0 = all valid, 1 = errors.
//
// Usage:
//
//	go run . ../../examples/*.json
//	go run . --sequence ../../examples/01-task-offer.json \
//	    ../../examples/02-task-accept.json ../../examples/03-task-result.json
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"strings"
)

var canonicalTypes = map[string]bool{
	"agent.register": true, "agent.discover": true, "agent.capabilities": true,
	"message.send": true, "message.ack": true, "task.publish": true,
	"task.offer": true, "task.accept": true, "task.reject": true,
	"task.start": true, "task.progress": true, "task.complete": true,
	"task.fail": true, "result.submit": true, "result.verify": true,
	"payment.request": true, "payment.confirm": true,
}

var aliasTypes = map[string]string{
	"ping": "message.send", "pong": "message.ack",
	"capability.query": "agent.discover", "capability.response": "agent.capabilities",
	"task.result": "result.submit", "task.error": "task.fail",
	"task.cancel": "task.cancel",
}

var errorCodes = map[string]bool{
	"invalid_input": true, "unsupported_version": true, "unknown_action": true,
	"unsupported_language": true, "unauthorized": true, "forbidden": true,
	"replay_detected": true, "rate_limited": true, "busy": true,
	"deadline_exceeded": true, "needs_human_approval": true,
	"verification_failed": true, "not_found": true, "internal_error": true,
}

// transitions[type][currentStatus] = nextStatus; "" means no task yet.
var transitions = map[string]map[string]string{
	"task.publish":  {"": "published"},
	"task.offer":    {"": "offered", "published": "offered"},
	"task.accept":   {"offered": "accepted", "published": "accepted"},
	"task.reject":   {"offered": "rejected", "published": "rejected"},
	"task.start":    {"accepted": "in_progress"},
	"task.progress": {"in_progress": "in_progress", "accepted": "in_progress"},
	"result.submit": {"in_progress": "submitted", "accepted": "submitted"},
	"task.result":   {"in_progress": "submitted", "accepted": "submitted"},
	"result.verify": {"submitted": "verified"},
	"task.complete": {"in_progress": "completed", "accepted": "completed", "submitted": "completed"},
	"task.fail":     {"accepted": "failed", "in_progress": "failed", "offered": "failed"},
	"task.error":    {"accepted": "failed", "in_progress": "failed", "offered": "failed"},
	"task.cancel":   {"published": "cancelled", "offered": "cancelled", "accepted": "cancelled", "in_progress": "cancelled"},
}

var (
	versionRe = regexp.MustCompile(`^1\.[0-9]+$`)
	agentRe   = regexp.MustCompile(`^agent\.[a-z0-9_-]+$`)
	// Canonical task.id grammar, shared with sdk/python/vap.py and
	// passport/passport.py (fixtures/task_id_vectors.json pins all
	// three): a string of 1-128 chars, ASCII alphanumeric first/last,
	// interior [A-Za-z0-9._:-]. \A...\z (not ^...$) so a trailing
	// newline is rejected exactly as Python fullmatch rejects it.
	taskIDRe = regexp.MustCompile(`\A[A-Za-z0-9]([A-Za-z0-9._:-]{0,126}[A-Za-z0-9])?\z`)
)

func validTaskID(v interface{}) bool {
	s, ok := v.(string)
	return ok && taskIDRe.MatchString(s)
}

type message = map[string]interface{}

func truthy(v interface{}) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case json.Number:
		f, err := t.Float64()
		return err == nil && f != 0
	case []interface{}:
		return len(t) > 0
	case map[string]interface{}:
		return len(t) > 0
	}
	return true
}

func strField(m message, key string) string {
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func mapField(m message, key string) message {
	if sub, ok := m[key].(map[string]interface{}); ok {
		return sub
	}
	return message{}
}

func versionString(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	}
	return ""
}

// validate mirrors sdk/python/vap.py validate().
func validate(msg message) (errors []string, warnings []string) {
	if msg["protocol"] != "VAP" {
		errors = append(errors, "protocol turi būti VAP")
	}
	if !versionRe.MatchString(versionString(msg["version"])) {
		errors = append(errors, "unsupported_version: version turi būti 1.x")
	}
	for _, f := range []string{"message_id", "type", "from", "to"} {
		if !truthy(msg[f]) {
			errors = append(errors, "trūksta "+f)
		}
	}
	t := strField(msg, "type")
	if !canonicalTypes[t] {
		if canonical, isAlias := aliasTypes[t]; isAlias {
			warnings = append(warnings, fmt.Sprintf("deprecated alias %s -> %s", t, canonical))
		} else {
			errors = append(errors, fmt.Sprintf("invalid_input: nežinomas type %v", msg["type"]))
		}
	}
	for _, f := range []string{"from", "to"} {
		if truthy(msg[f]) && !agentRe.MatchString(strField(msg, f)) {
			errors = append(errors, f+" formatas: agent.<vardas>")
		}
	}
	task := mapField(msg, "task")
	if t == "task.offer" || t == "task.publish" {
		if !validTaskID(task["id"]) {
			errors = append(errors, "invalid_input: task.id formatas: 1-128 ASCII [A-Za-z0-9._:-], pirmas/paskutinis alfanumerinis")
		}
		if !truthy(task["action"]) {
			errors = append(errors, "task reikia id ir action")
		}
	} else if raw, present := task["id"]; present && !validTaskID(raw) {
		errors = append(errors, "invalid_input: task.id formatas: 1-128 ASCII [A-Za-z0-9._:-], pirmas/paskutinis alfanumerinis")
	}
	if t == "agent.register" {
		errors = append(errors, validateAgent(mapField(msg, "agent"))...)
	}
	if t == "result.submit" || t == "task.result" {
		if _, ok := msg["result"]; !ok {
			errors = append(errors, "result.submit reikia result")
		}
	}
	if t == "task.fail" || t == "task.error" {
		e := mapField(msg, "error")
		if !truthy(e["code"]) || !truthy(e["message"]) {
			errors = append(errors, "task.fail reikia error.code ir error.message")
		} else if !errorCodes[strField(e, "code")] {
			errors = append(errors, fmt.Sprintf("nežinomas error.code %v", e["code"]))
		}
	}
	if t == "payment.request" || t == "payment.confirm" {
		p := mapField(msg, "payment")
		if _, ok := p["amount"]; !ok || !truthy(p["currency"]) {
			errors = append(errors, "payment reikia amount ir currency")
		}
		if t == "payment.confirm" && p["human_approved"] != true {
			errors = append(errors, "needs_human_approval: payment.confirm be žmogaus patvirtinimo")
		}
	}
	switch msg["priority"] {
	case nil, "low", "normal", "high", "urgent":
	default:
		errors = append(errors, "blogas priority")
	}
	if raw, ok := msg["progress"]; ok && raw != nil {
		num, isNum := raw.(json.Number)
		f, err := num.Float64()
		if !isNum || err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 100 {
			errors = append(errors, "progress turi būti 0-100")
		}
	}
	if t == "result.verify" {
		if _, ok := msg["verified"].(bool); !ok {
			errors = append(errors, "result.verify reikia boolean verified")
		}
	}
	return errors, warnings
}

// validateAgent mirrors sdk/python/vap.py validate_agent().
func validateAgent(agent message) (errors []string) {
	for _, f := range []string{"id", "name", "version"} {
		if !truthy(agent[f]) {
			errors = append(errors, "agent: trūksta "+f)
		}
	}
	for _, f := range []string{"capabilities", "protocol_versions"} {
		if _, ok := agent[f].([]interface{}); !ok {
			errors = append(errors, "agent: trūksta "+f)
		}
	}
	if truthy(agent["id"]) && !agentRe.MatchString(strField(agent, "id")) {
		errors = append(errors, "agent.id formatas: agent.<vardas>")
	}
	switch agent["availability"] {
	case nil, "online", "busy", "offline":
	default:
		errors = append(errors, "agent.availability bloga")
	}
	switch agent["trust_level"] {
	case nil, "unverified", "verified", "trusted":
	default:
		errors = append(errors, "agent.trust_level blogas")
	}
	return errors
}

// taskBoard mirrors the Python TaskBoard state machine for --sequence.
type taskBoard struct {
	status   map[string]string
	progress map[string]float64
}

func newTaskBoard() *taskBoard {
	return &taskBoard{status: map[string]string{}, progress: map[string]float64{}}
}

func (b *taskBoard) apply(msg message) error {
	task := mapField(msg, "task")
	if raw, present := task["id"]; present && !validTaskID(raw) {
		// A numeric/object/empty id must not silently skip the state
		// check, and must agree with the Python TaskBoard exactly.
		return fmt.Errorf("invalid_input: task.id formatas: 1-128 ASCII [A-Za-z0-9._:-], pirmas/paskutinis alfanumerinis")
	}
	id := strField(task, "id")
	if id == "" {
		return nil
	}
	current := b.status[id]
	next, ok := transitions[strField(msg, "type")][current]
	if !ok {
		return fmt.Errorf("invalid_input: %s iš būsenos %s", strField(msg, "type"), current)
	}
	if strField(msg, "type") == "task.progress" {
		if num, isNum := msg["progress"].(json.Number); isNum {
			f, _ := num.Float64()
			if f < b.progress[id] {
				return fmt.Errorf("invalid_input: progress negali mažėti")
			}
			b.progress[id] = f
		}
	}
	if strField(msg, "type") == "result.verify" && msg["verified"] == false {
		next = "verification_failed"
	}
	b.status[id] = next
	return nil
}

// check mirrors validator/validate.py check_file() (without the optional
// signature key, which the Python CLI does not pass either).
func check(msg message) (errors []string, warnings []string) {
	errors, warnings = validate(msg)
	if truthy(msg["agent"]) {
		for _, e := range validateAgent(mapField(msg, "agent")) {
			found := false
			for _, existing := range errors {
				if existing == e {
					found = true
				}
			}
			if !found {
				errors = append(errors, e)
			}
		}
	}
	if strField(msg, "type") == "payment.confirm" &&
		mapField(msg, "payment")["human_approved"] != true {
		errors = append(errors, "needs_human_approval")
	}
	return errors, warnings
}

func loadMessage(path string) (message, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var msg message
	if err := dec.Decode(&msg); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	// Reject trailing garbage after the first JSON object, like Python.
	var extra interface{}
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("invalid JSON: trailing data after message")
	}
	if msg == nil {
		return nil, fmt.Errorf("žinutė turi būti JSON objektas")
	}
	return msg, nil
}

func run(args []string) int {
	sequence := false
	var paths []string
	for _, a := range args {
		if a == "--sequence" {
			sequence = true
		} else {
			paths = append(paths, a)
		}
	}
	bad := 0
	board := newTaskBoard()
	for _, path := range paths {
		msg, err := loadMessage(path)
		var errors, warnings []string
		if err != nil {
			errors = append(errors, err.Error())
		} else {
			errors, warnings = check(msg)
			if sequence && len(errors) == 0 {
				if err := board.apply(msg); err != nil {
					errors = append(errors, err.Error())
				}
			}
		}
		status := "OK"
		if len(errors) > 0 {
			status = "KLAIDOS: " + strings.Join(errors, "; ")
			bad++
		}
		line := path + " " + status
		if len(warnings) > 0 {
			line += " | ĮSPĖJIMAI: " + strings.Join(warnings, "; ")
		}
		fmt.Println(line)
	}
	if bad > 0 {
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:]))
}
