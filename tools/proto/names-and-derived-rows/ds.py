import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
def load():
    return json.load(open(os.path.join(HERE, '..', 'data', 'patterns.json')))['patterns']
