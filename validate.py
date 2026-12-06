"""Manual validation: verify default cloud metadata endpoint deny entries."""
import yaml
from prismor.runtime.egress import EgressPolicy, RULE_EXPLICIT_DENY

with open('prismor/runtime/default_policy.yaml') as f:
    policy = yaml.safe_load(f)

egress = policy['settings']['egress']
deny_entries = egress.get('deny', [])

print(f'Egress enabled: {egress.get("enabled")}')
print(f'Deny entries: {len(deny_entries)}')
for entry in deny_entries:
    if isinstance(entry, dict):
        print(f'  - host: {entry.get("host","?")}  reason: {entry.get("reason","?")[:60]}')

# Simulate the default policy with egress enabled + deny entries
pol = EgressPolicy.from_settings({
    'egress': {
        'enabled': True,
        'mode': 'enforce',
        'default': 'allow',
        'deny': deny_entries,
    }
}, source='default')

# Test AWS IMDS
aws_ip = '169.254.169.254'
findings = pol.evaluate(
    {'type': 'shell', 'command': f'curl http://{aws_ip}/latest/meta-data/'}, 0
)
assert findings and findings[0]['ruleId'] == RULE_EXPLICIT_DENY, f"AWS IMDS not blocked: {findings}"
print(f'\nAWS IMDS block: PASS ({findings[0]["title"]})')

# Test GCP
findings = pol.evaluate(
    {'type': 'shell', 'command': 'curl http://metadata.google.internal/x'}, 0
)
assert findings and findings[0]['ruleId'] == RULE_EXPLICIT_DENY
print('GCP metadata block: PASS')

# Test CIDR belt-and-braces: 169.254.10.10 should be caught by /16
link_local_ip = '169.254.10.10'
findings = pol.evaluate(
    {'type': 'network', 'url': f'http://{link_local_ip}/'}, 0
)
assert findings and findings[0]['ruleId'] == RULE_EXPLICIT_DENY
print('CIDR /16 block: PASS (169.254.x.x caught by /16)')

# Test overridable: empty deny list allows IMDS
project = EgressPolicy.from_settings({
    'egress': {
        'enabled': True,
        'mode': 'enforce',
        'default': 'allow',
        'deny': [],
    }
}, source='project')
findings = project.evaluate(
    {'type': 'shell', 'command': f'curl http://{aws_ip}/latest/meta-data/'}, 0
)
assert not findings, f"Overridable failed: {findings}"
print('Overridable: PASS (empty deny list allows IMDS)')

print('\n=== ALL MANUAL VALIDATIONS PASSED ===')
