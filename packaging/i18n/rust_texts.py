"""Textes français du serveur et de l'agent : littéraux Rust, hors tests, commentaires et journal technique."""
import pathlib, re

ROOT = pathlib.Path(__file__).resolve().parents[2]
# Un accent, ou deux mots dont un mot-outil français.
FRENCH = re.compile(r"[àâçéèêëîïôùûüœÀÉÈÊ«»]|(?:^|[\s'(])(?:le|la|les|l'|du|des|un|une|pas|ne|sur|pour|par|est|sont|avec|sans|dans|au|aux|ce|cette|aucun|aucune|et|ou|mot|jours?|erreur|serveur|introuvable|droits|compte|jeton|depuis|vers|requise?|invalides?|inconnue?|impossible|manquante?|inattendue?|injoignable|illisible|inutilisable|absente?|banni|ligne|attente|contact|disque|envoi|fichier|couleur|ordre)(?=$|[\s.,:;)'’])", re.I)
SQL = re.compile(r"\b(?:SELECT|UPDATE|INSERT|DELETE|PRAGMA)\b.*\b(?:FROM|SET|INTO|WHERE)\b", re.S)
LOG = re.compile(r"(?:tracing::)?\b(?:trace|debug|info|warn|error|event|println|eprintln|print|eprint|debug_assert|assert|assert_eq|assert_ne|panic|unreachable|log_line)!\s*[({\[]|\.expect\(")


def tokens(src):
    """(position, texte) des littéraux ; commentaires et caractères sautés."""
    i, n = 0, len(src)
    while i < n:
        if src.startswith("//", i):
            i = src.find("\n", i)
            if i < 0:
                return
        elif src.startswith("/*", i):
            i = src.find("*/", i) + 2
        elif m := re.compile(r'(?<![A-Za-z0-9_])b?r(#*)"').match(src, i):
            end = src.find('"' + m[1], m.end())
            yield i, end + 1 + len(m[1]), src[m.end():end]
            i = end + 1 + len(m[1])
        elif src[i] == '"':
            j = i + 1
            while src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            text = re.sub(r"\\\n\s*", "", src[i + 1:j])
            text = re.sub(r"\\u\{([0-9a-fA-F]+)\}", lambda m: chr(int(m[1], 16)), text)
            text = text.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"').replace("\\\\", "\\")
            yield i, j + 1, text
            i = j + 1
        elif m := re.compile(r"'(?:\\[^u]|\\u\{[^}]*\}|[^\\'])'").match(src, i):
            i = m.end()
        else:
            i += 1


def closing(src, start, inside):
    """Fin du bloc ouvert en `start`, sans compter ce qui est dans un littéral."""
    depth, i = 0, start
    while i < len(src):
        if i in inside:
            i = inside[i]
            continue
        if src[i] in "([{":
            depth += 1
        elif src[i] in ")]}":
            depth -= 1
            if not depth:
                return i
        i += 1
    return len(src)


def texts(path):
    src = path.read_text()
    found = list(tokens(src))
    inside = {a: b for a, b, _ in found}
    skip = []
    for m in re.finditer(r"#\[cfg\(test\)\]\s*(?:pub )?mod \w+ \{", src):
        skip.append((m.start(), closing(src, m.end() - 1, inside)))
    for m in LOG.finditer(src):
        skip.append((m.start(), closing(src, m.end() - 1, inside)))
    for a, _, text in found:
        if any(x <= a < y for x, y in skip):
            continue
        # D'une requête SQL, seuls les messages qu'elle enregistre.
        parts = re.findall(r"'([^']+)'", text) if SQL.search(text) else [text]
        for part in parts:
            if FRENCH.search(part) and not re.fullmatch(r"[a-z]+\.[a-z_.]+", part):
                yield src.count("\n", 0, a) + 1, part


def normal(text):
    """Texte d'un format! : chaque valeur devient {}."""
    return re.sub(r"\{\{|\}\}|\{[^{}]*\}", lambda m: {"{{": "{", "}}": "}"}.get(m[0], "{}"), text).strip()


def all_texts():
    out = {}
    for crate in ("server", "agent", "common"):
        for path in sorted((ROOT / "crates" / crate / "src").rglob("*.rs")):
            if "tests" in path.parts or path.name == "tests.rs":
                continue
            for line, text in texts(path):
                out.setdefault(normal(text), []).append(f"{path.relative_to(ROOT)}:{line}")
    return out


if __name__ == "__main__":
    for text, where in all_texts().items():
        print(f"{where[0].replace('crates/', '').replace('/src', '')}|{text!r}")
