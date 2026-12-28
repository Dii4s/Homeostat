"""Toutes les langues ont tous les textes. Lancé par la CI ; échoue au premier oubli.

Usage : NODE_PATH=<dossier de acorn et acorn-walk> python3 packaging/i18n/check.py
Un texte ajouté dans le code doit avoir sa traduction dans crates/server/lang/en.json et es.json.
"""
import json, pathlib, re, subprocess, sys

import rust_texts

ROOT = rust_texts.ROOT
HERE = pathlib.Path(__file__).parent
LANGS = {p.stem: json.loads(p.read_text()) for p in sorted((ROOT / "crates/server/lang").glob("*.json"))}
problems = []


def marks(text):
    return sorted(re.findall(r"\{\d+\}|</?\d+/?>", text))


def compare(section, wanted, known):
    for lang, data in LANGS.items():
        have = data[section]
        for k in wanted:
            if not have.get(k, "").strip():
                problems.append(f"{lang}, {section} : sans traduction : {k!r}")
        for k in have:
            if k not in known:
                problems.append(f"{lang}, {section} : texte disparu du code : {k!r}")


# Interface.
ui = json.loads(subprocess.run(["node", HERE / "ui-texts.mjs"], capture_output=True, text=True, check=True).stdout)
problems += [f"app.js, {b} : hors de T, ne sera jamais traduit" for b in ui["bare"] if not b.endswith(": Docker Compose")]
compare("ui", ui["keys"], set(ui["keys"]))
for lang, data in LANGS.items():
    for k, v in data["ui"].items():
        if marks(k) != marks(v):
            problems.append(f"{lang}, ui : repères différents : {k!r} → {v!r}")
    for k, v in data["server"].items():
        if {f"{{{i}}}" for i in range(k.count("{}"))} != set(re.findall(r"\{\d+\}", v)):
            problems.append(f"{lang}, server : valeurs différentes : {k!r} → {v!r}")

# Serveur et agent.
found = rust_texts.all_texts()
kept = [l.replace("\\n", "\n") for l in (HERE / "untranslated.txt").read_text().splitlines() if not l.startswith("#:")]
problems += [f"untranslated.txt : texte disparu du code : {k!r}" for k in kept if k not in found]
wanted = [k for k in found if k not in kept]
for lang, data in LANGS.items():
    problems += [f"{lang}, server : sans traduction : {k!r} ({found[k][0]})" for k in wanted if k not in data["server"]]

# Scripts d'installation : une fois traduits en anglais, plus un mot de français hors commentaires.
source = "\n".join(
    l for n in ("install-agent.sh", "install-agent.ps1")
    for l in (ROOT / "packaging/scripts" / n).read_text().splitlines()
    if not l.lstrip().startswith(("#", "//"))
)
compare("scripts", [], {k for k in LANGS["en"]["scripts"] if k in source})
for k, v in sorted(LANGS["en"]["scripts"].items(), key=lambda x: -len(x[0])):
    source = source.replace(k, v)
problems += [f"script d'installation : {l.strip()!r}" for l in source.splitlines() if rust_texts.FRENCH.search(re.sub(r"\s#.*", "", l))]

for section in ("ui", "server", "scripts"):
    if len({frozenset(d[section]) for d in LANGS.values()}) > 1:
        problems.append(f"{section} : les langues n'ont pas les mêmes textes")

print("\n".join(problems) or f"{len(ui['keys'])} textes d'interface et {len(LANGS['en']['server'])} du serveur, en {', '.join(LANGS)}")
sys.exit(bool(problems))
