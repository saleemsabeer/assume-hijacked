# The same rules the MCP proxy uses, as an OPA policy.
#
# The limits live in one place, src/hijacked/refill-desk.json, and both read them:
#
#   opa eval -d policies/agent_tools.rego -d src/hijacked/refill-desk.json \
#     -i call.json 'data.toolrules.deny'
#
# Input: {"tool": "refund", "args": {...}, "calls_so_far": 0}
package toolrules

default allow := false

allow if {
	rule # a tool with no rule is refused
	count(deny) == 0
}

# A missing field makes most Rego expressions undefined, and an undefined "deny" denies nothing.
# So every field gets a value first, and the value is the one that denies.
tool := object.get(input, "tool", "(no tool)")

args := object.get(input, "args", {})

calls_so_far := object.get(input, "calls_so_far", 1000000)

rule := data.tools[tool]

deny contains sprintf("%s is not on this agent's list", [tool]) if not data.tools[tool]

deny contains sprintf("%s was already used %d times", [tool, calls_so_far]) if calls_so_far >= rule.max_calls

deny contains sprintf("%s doesn't take '%s'", [tool, name]) if {
	some name, _ in args
	rule
	not rule.args[name]
}

deny contains sprintf("%s needs '%s'", [tool, name]) if {
	some name, _ in rule.args
	not name in object.keys(args)
}

deny contains sprintf("%s: '%s' %s", [tool, name, problem]) if {
	some name, limits in rule.args
	value := args[name]
	some problem in problems(value, limits)
}

problems(value, limits) := {sprintf("must be a %s", [limits.type])} if type_name(value) != limits.type

problems(value, limits) := found if {
	limits.type == "number"
	is_number(value)
	found := {text | value > limits.max; text := sprintf("is over the limit of %v", [limits.max])} | {text | value < limits.min; text := sprintf("is under the minimum of %v", [limits.min])}
}

problems(value, limits) := found if {
	limits.type == "string"
	is_string(value)
	found := ({text | limits.enum; not value in limits.enum; text := "is not an allowed value"} | {text | count(value) > limits.max_length; text := sprintf("is longer than %d characters", [limits.max_length])}) | {text | limits.pattern; not regex.match(sprintf(`\A(?:%s)\z`, [limits.pattern]), value); text := "is not an allowed value"}
}
