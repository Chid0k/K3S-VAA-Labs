# METADATA
# title: Bat buoc khai bao resources.limits.memory
# schemas:
#   - input: schema["kubernetes"]
# custom:
#   id: MYCORP-002
#   severity: MEDIUM
#   recommended_action: "Khai bao resources.limits.memory"
#   input:
#     selector:
#       - type: kubernetes
package user.mycorp.memory_limit

import rego.v1

deny contains res if {
	some c in input.spec.template.spec.containers
	not c.resources.limits.memory
	res := result.new(sprintf("Container '%s' thieu limits.memory", [c.name]), c)
}
