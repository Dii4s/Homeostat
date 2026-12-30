"""La documentation anglaise et la française disent la même chose, au moins dans leur forme. Lancé par la CI.

Usage : python3 packaging/i18n/docs.py
Compare, section par section, les titres, les lignes de tableau, les puces, les étapes, les blocs de code et les noms
techniques entre accents graves, et vérifie les liens internes.
"""
import collections, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
PAIRS = [("CHANGELOG.md", "CHANGELOG.fr.md"), ("docs/TECHNICAL.md", "docs/TECHNIQUE.md")]
SHAPES = {
    "titres": r"#{2,} ", "lignes de tableau": r"\|", "puces": r"\s*[-*] ", "étapes": r"\s*\d+\. ", "citations": r"\s*> ",
    "blocs de code": r"\s*```",
}
problems = []


def sections(path):
    """(titre, lignes) de chaque « ## », hors blocs de code."""
    out, code = [("début", [])], False
    for line in (ROOT / path).read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("```"):
            code = not code
            out[-1][1].append(line)
        elif not code:
            if line.startswith("## "):
                out.append((line[3:], []))
            else:
                out[-1][1].append(line)
    return out


def slug(title):
    return re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")


for en, fr in PAIRS:
    a, b = sections(en), sections(fr)
    if len(a) != len(b):
        problems.append(f"{en} a {len(a) - 1} sections, {fr} en a {len(b) - 1}")
    for (ta, la), (tb, lb) in zip(a, b):
        if ta.split()[0] != tb.split()[0] and re.match(r"\d", ta + tb):
            problems.append(f"{en} « {ta} » en face de {fr} « {tb} »")
            break
        for what, shape in SHAPES.items():
            na, nb = (sum(bool(re.match(shape, l)) for l in ls) for ls in (la, lb))
            if na != nb:
                problems.append(f"{what} : {na} dans {en} « {ta} », {nb} dans {fr} « {tb} »")
        # Commandes, chemins et réglages : sans mot de français ni valeur à remplir, ils sont les mêmes des deux côtés.
        ca, cb = (collections.Counter(re.findall(r"`([a-z_./]+[._/][a-z_./]+)`", " ".join(ls))) for ls in (la, lb))
        for x in sorted((set(ca) ^ set(cb)) - {"owner/project"}):
            problems.append(f"`{x}` : seulement dans {en if x in ca else fr}, « {ta if x in ca else tb} »")
    for path in (en, fr):
        text = (ROOT / path).read_text(encoding="utf-8")
        known = {slug(t) for t in re.findall(r"^#{1,6} (.+)$", text, re.M)}
        problems += [f"{path} : lien mort #{x}" for x in re.findall(r"\]\(#([^)]+)\)", text) if x not in known]

readme = (ROOT / "README.md").read_text(encoding="utf-8")
for path, anchor in re.findall(r"\]\(((?:docs/)?[\w.]+\.md)(?:#([^)]+))?\)", readme):
    text = (ROOT / path).read_text(encoding="utf-8") if (ROOT / path).exists() else ""
    if not text or anchor and anchor not in {slug(t) for t in re.findall(r"^#{1,6} (.+)$", text, re.M)}:
        problems.append(f"README.md : lien mort {path}#{anchor}")

print("\n".join(problems) or "documentation : anglais et français alignés")
sys.exit(bool(problems))
