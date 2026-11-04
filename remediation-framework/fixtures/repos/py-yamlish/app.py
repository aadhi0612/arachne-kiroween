import yamlish

def config(text):
    return yamlish.load(text)

def port(text):
    return int(config(text)["port"])
