# Strips // and /* */ comments and the trailing commas they may leave, so a
# Tinode config (JSON with comments) can be loaded with json.loads.
import json
import re
import sys


def load(path):
    raw = open(path, encoding='utf-8').read()
    out = []
    instr = esc = False
    i = 0
    while i < len(raw):
        c = raw[i]
        if instr:
            out.append(c)
            if esc:
                esc = False
            elif c == '\\':
                esc = True
            elif c == '"':
                instr = False
        elif c == '"':
            instr = True
            out.append(c)
        elif raw.startswith('//', i):
            while i < len(raw) and raw[i] != '\n':
                i += 1
            continue
        elif raw.startswith('/*', i):
            i = raw.index('*/', i) + 2
            continue
        else:
            out.append(c)
        i += 1
    text = re.sub(r',(\s*[}\]])', r'\1', ''.join(out))
    return json.loads(text)


if __name__ == '__main__':
    json.dump(load(sys.argv[1]), sys.stdout, indent=2, ensure_ascii=False)
    print()
