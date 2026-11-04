def parse(text):
    out = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1); out[k.strip()] = v.strip()
    return out

def dump(d):
    return "\n".join(f"{k}: {v}" for k, v in d.items())
