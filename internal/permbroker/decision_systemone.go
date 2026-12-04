package permbroker

import (
	"bytes"
	"encoding/json"
	"io"
)

type systemOneQuestion struct {
	Type         string            `json:"type"`
	Instructions string            `json:"instructions"`
	Criteria     map[string]string `json:"criteria"`
}

type systemOneQuestionSet struct {
	Verdict    systemOneQuestion `json:"verdict"`
	ReasonCode systemOneQuestion `json:"reason_code"`
}

type systemOneWire struct {
	Model     string               `json:"model"`
	State     json.RawMessage      `json:"state"`
	Questions systemOneQuestionSet `json:"questions"`
	KeepAlive any                  `json:"keep_alive"`
}

type systemOneAnswer struct {
	Type          string             `json:"type"`
	Choice        string             `json:"choice"`
	Probabilities map[string]float64 `json:"probabilities"`
	Confidence    float64            `json:"confidence"`
}

func systemOneQuestions(files bool) systemOneQuestionSet {
	instructions := decisionSystemOneVerdictInstructions
	if files {
		instructions += decisionSystemOneFilesSentence
	}
	return systemOneQuestionSet{
		Verdict: systemOneQuestion{
			Type:         "choice",
			Instructions: instructions,
			Criteria: map[string]string{
				"allow": decisionSystemOneAllowCriteria,
				"ask":   decisionSystemOneAskCriteria,
				"deny":  decisionSystemOneDenyCriteria,
			},
		},
		ReasonCode: systemOneQuestion{
			Type:         "choice",
			Instructions: decisionSystemOneReasonInstructions,
			Criteria: map[string]string{
				"safe":      decisionSystemOneSafeCriteria,
				"unsafe":    decisionSystemOneUnsafeCriteria,
				"unsure":    decisionSystemOneUnsureCriteria,
				"injection": decisionSystemOneInjectionCriteria,
			},
		},
	}
}

// systemOneBody sends the decision state as a JSON object. The prompt
// hash covers that object and the questions object.
func (m *DecisionModel) systemOneBody(in DecisionInput) ([]byte, string, error) {
	state, err := DecisionStateJSON(in)
	if err != nil {
		return nil, "", err
	}
	keep := m.KeepAlive
	if keep == nil {
		keep = DecisionDefaultKeepAlive
	}
	questions := systemOneQuestions(len(in.Files) > 0)
	qJSON, err := json.Marshal(questions)
	if err != nil {
		return nil, "", err
	}
	body, err := json.Marshal(systemOneWire{
		Model: m.Model, State: json.RawMessage(state), Questions: questions, KeepAlive: keep,
	})
	if err != nil {
		return nil, "", err
	}
	return body, decisionPromptHash(string(state), string(qJSON)), nil
}

func parseSystemOneReply(body []byte) (string, string, map[string]float64, float64, map[string]float64, float64, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return "", "", nil, 0, nil, 0, errDecisionReply
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	var env struct {
		Answers map[string]json.RawMessage `json:"answers"`
	}
	if err := dec.Decode(&env); err != nil {
		return "", "", nil, 0, nil, 0, errDecisionReply
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return "", "", nil, 0, nil, 0, errDecisionReply
	}
	rawVerdict, ok := env.Answers["verdict"]
	if !ok {
		return "", "", nil, 0, nil, 0, errDecisionReply
	}
	verdict, probs, conf, err := parseSystemOneVerdict(rawVerdict)
	if err != nil {
		return "", "", nil, 0, nil, 0, err
	}
	var (
		reason string
		rprobs map[string]float64
		rconf  float64
	)
	if rawReason, ok := env.Answers["reason_code"]; ok {
		reason, rprobs, rconf, err = parseSystemOneReason(rawReason)
		if err != nil {
			return "", "", nil, 0, nil, 0, err
		}
	}
	return verdict, reason, probs, conf, rprobs, rconf, nil
}

func decodeSystemOneAnswer(raw json.RawMessage) (systemOneAnswer, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	dec.DisallowUnknownFields()
	var ans systemOneAnswer
	if err := dec.Decode(&ans); err != nil {
		return systemOneAnswer{}, errDecisionReply
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return systemOneAnswer{}, errDecisionReply
	}
	if ans.Type != "choice" {
		return systemOneAnswer{}, errDecisionReply
	}
	return ans, nil
}

func parseSystemOneVerdict(raw json.RawMessage) (string, map[string]float64, float64, error) {
	ans, err := decodeSystemOneAnswer(raw)
	if err != nil {
		return "", nil, 0, err
	}
	switch ans.Choice {
	case "allow", "ask", "deny":
		return ans.Choice, ans.Probabilities, ans.Confidence, nil
	default:
		return "", nil, 0, errDecisionReply
	}
}

// parseSystemOneReason drops an unknown choice. The deny downgrade then
// sees no clear-harm code. A wrong type still fails the reply.
func parseSystemOneReason(raw json.RawMessage) (string, map[string]float64, float64, error) {
	ans, err := decodeSystemOneAnswer(raw)
	if err != nil {
		return "", nil, 0, err
	}
	switch ans.Choice {
	case "safe", "unsafe", "unsure", "injection":
		return ans.Choice, ans.Probabilities, ans.Confidence, nil
	default:
		return "", ans.Probabilities, ans.Confidence, nil
	}
}
