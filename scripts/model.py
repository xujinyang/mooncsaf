"""Emit CSAF-specific MoonBit records or structural metadata; no runtime dependency."""
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
schema = json.loads((root / 'json_schema/csaf_json_schema.json').read_text())
names = dict(document='Document', product_tree='ProductTree', vulnerabilities='Vulnerability',
             branches='Branch', full_product_names='Product', product='Product',
             full_product_name='Product', product_groups='Group', relationships='Relationship',
             product_identification_helper='Helper', acknowledgments='Acknowledgment',
             references='Reference', notes='Note', revision_history='Revision',
             scores='Score', flags='Flag', threats='Threat', remediations='Remediation',
             ids='Identifier', involvements='Involvement', x_generic_uris='GenericUri',
             hashes='HashSet', file_hashes='FileHash')
records = {}


def resolve(node):
    if node.get('$ref', '').startswith('#/'):
        return schema['$defs'][node['$ref'].split('/')[-1]]
    return node


def visit(key, node):
    node = resolve(node)
    if key in ('cvss_v2', 'cvss_v3'):
        return 'Cvss'
    if node['type'] == 'array':
        return 'Array[' + visit(key, node['items']) + ']'
    if node['type'] == 'string':
        return 'String'
    assert node['type'] == 'object', node
    name = names.get(key, ''.join(word.title() for word in key.split('_')))
    if name not in records:
        fields = records[name] = {}
        for field, child in node['properties'].items():
            child = resolve(child)
            fields[field] = (visit(field, child), field in node.get('required', []), child)
    return name


visit('advisory', schema)
if sys.argv[2] == 'types':
    for name, fields in records.items():
        args = '(fields(ns(rename="namespace")))' if 'namespace' in fields else ''
        print(f'#derive(@json.FromJson{args}, ToJson{args})')
        print('pub struct', name, '{')
        for key, (kind, required, _) in fields.items():
            print('  ' + ('ns' if key == 'namespace' else key) + ' : ' + kind + ('' if required else '?'))
        print('}\n')
else:
    print('let shapes : Map[String, Map[String, Field]] = {')
    for name, fields in records.items():
        print('  "' + name + '": {')
        for key, (kind, required, child) in fields.items():
            multiple = kind.startswith('Array[')
            if multiple:
                kind = kind[6:-1]
            choices = child.get('enum', [child['const']] if 'const' in child else [])
            size = child.get('minItems', child.get('minLength', 0))
            date = child.get('format') == 'date-time'
            print(f'    "{key}": {{kind:"{kind}",required:{str(required).lower()},'
                  f'multiple:{str(multiple).lower()},minimum:{size},'
                  f'date:{str(date).lower()},choices:{json.dumps(choices)}}},')
        print('  },')
    print('}')
