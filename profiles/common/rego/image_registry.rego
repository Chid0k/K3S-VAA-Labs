# METADATA
# title: Image phai co tag co dinh va khong dung "latest"
# schemas:
#   - input: schema["kubernetes"]
# custom:
#   id: MYCORP-001
#   severity: HIGH
#   recommended_action: "Ghim tag cu the hoac digest"
#   input:
#     selector:
#       - type: kubernetes
package user.mycorp.image_tag

import rego.v1

containers contains c if {
	some c in input.spec.template.spec.containers
}

deny contains res if {
	some c in containers
	not regex.match(`(:[A-Za-z0-9._-]+|@sha256:[a-f0-9]{64})$`, c.image)
	res := result.new(sprintf("Container '%s' dung image khong ghim tag: %s", [c.name, c.image]), c)
}

deny contains res if {
	some c in containers
	endswith(c.image, ":latest")
	res := result.new(sprintf("Container '%s' dung tag latest", [c.name]), c)
}
