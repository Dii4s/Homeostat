#!/usr/bin/env python3
"""Écrit les modèles Zabbix (7.0 LTS et 8.0, en trois langues) à partir d'une seule description.

Usage : python3 packaging/zabbix/generate.py   (paquet python3-yaml)

Les textes sont écrits ici en français, leurs traductions dans lang.json : un texte non traduit
arrête la génération. Les identifiants viennent des clés et des libellés français, dans toutes
les langues : importer le modèle dans une autre langue change ses textes, sans doublon.
"""
import hashlib
import json
import pathlib
import sys

import yaml

HERE = pathlib.Path(__file__).parent
URL, TOKEN = "{$HOMEOSTAT.URL}", "{$HOMEOSTAT.TOKEN}"
STATUS = "homeostat.status"
# Domaine réservé (RFC 2606) : il ne mène nulle part, donc le jeton non plus.
UNSET = "https://homeostat.invalid:7272"
LANGS = ("fr", "en", "es")
TEXTS = json.loads((HERE / "lang.json").read_text(encoding="utf-8"))
used, missing = set(), set()


def uid(*parts):
    """Identifiant stable d'un objet : réimporter le fichier met à jour, sans doublon."""
    h = hashlib.sha256("/".join(("homeostat",) + parts).encode()).hexdigest()
    return f"{h[:12]}4{h[13:16]}{'89ab'[int(h[16], 16) % 4]}{h[17:32]}"


class Text(str):
    pass


yaml.SafeDumper.add_representer(
    Text, lambda d, s: d.represent_scalar("tag:yaml.org,2002:str", s, style="|")
)


def step(kind, *params, **extra):
    s = {"type": kind}
    if params:
        s["parameters"] = [str(p) for p in params]
    return s | extra


def tags(component, **more):
    return [{"tag": "component", "value": component}] + [
        {"tag": k, "value": v} for k, v in more.items()
    ]


def build(version, lang):
    v8 = version == "8.0"
    colon = " : " if lang == "fr" else ": "

    def tr(text):
        used.add(text)
        if lang == "fr" or not text:
            return text
        if not TEXTS.get(text, {}).get(lang):
            missing.add((lang, text))
        return TEXTS.get(text, {}).get(lang, text)

    def template(name, title, intro, setup, own_items, macros):
        def key(k):
            return f"/{name}/{k}"

        def trigger(label, expression, priority, text="", **more):
            t = {
                "uuid": uid(name, "trigger", label),
                "expression": expression,
                "name": tr(label),
                "priority": priority,
            }
            if text:
                t["description"] = tr(text)
            return t | more | {"tags": [{"tag": "scope", "value": "availability" if priority in ("HIGH", "AVERAGE") else "notice"}]}

        def dependent(k, label, path, master=STATUS, component="homeostat", steps=None, triggers=None, item_tags=None, before="", **more):
            i = {
                "uuid": uid(name, "item", k),
                "name": before + tr(label),
                "type": "DEPENDENT",
                "key": k,
                "delay": "0",
                "preprocessing": [step("JSONPATH", path)] + (steps or []),
                "master_item": {"key": master},
                "tags": item_tags or tags(component),
            } | more
            if v8:
                del i["delay"]
            if triggers:
                i["triggers"] = triggers
            return i

        changed = [step("DISCARD_UNCHANGED_HEARTBEAT", "1h")]
        daily = [step("DISCARD_UNCHANGED_HEARTBEAT", "1d")]
        yes_no = {"valuemap": {"name": tr("Oui / non")}}

        items = [
            {
                "uuid": uid(name, "item", STATUS),
                "name": tr("État du parc (brut)"),
                "type": "HTTP_AGENT",
                "key": STATUS,
                "history": "0",
                "value_type": "TEXT",
                "trends": "0",
                "timeout": "15s",
                "url": f"{URL}/api/monitoring",
                "headers": [{"name": "Authorization", "value": f"Bearer {TOKEN}"}],
                "description": tr("Lu par le serveur ou le proxy Zabbix, avec le jeton créé dans Homeostat, Intégrations. Le certificat n'est pas vérifié, Homeostat étant livré avec un certificat auto-signé : s'il est public, cochez « SSL verify peer » et « SSL verify host » ici, et de nouveau après chaque import du modèle."),
                "tags": tags("raw"),
            },
            dependent("homeostat.version", "Version d'Homeostat", "$.version", steps=daily, value_type="CHAR", trends="0"),
            dependent(
                "homeostat.uptime", "Démarré depuis", "$.uptime", units="uptime",
                triggers=[
                    trigger(
                        "Adresse Homeostat non réglée", f"nodata({key('homeostat.uptime')},5m)=1 and \"{URL}\"=\"{UNSET}\"", "WARNING",
                        f"Sur le host qui porte ce modèle, donnez à la macro {URL} l'adresse de la console, et à {TOKEN} le jeton créé dans Homeostat, Intégrations.",
                    ),
                    trigger(
                        "Homeostat ne répond pas à Zabbix", f"nodata({key('homeostat.uptime')},5m)=1 and \"{URL}\"<>\"{UNSET}\"", "HIGH",
                        f"Rien reçu depuis 5 minutes. Service arrêté, adresse {URL} fausse, ou jeton {TOKEN} remplacé ou révoqué : le détail est sur l'élément « État du parc (brut) ».",
                    ),
                ],
            ),
        ]
        for k, label, path in [
            ("hosts.total", "Hosts", "hosts.total"),
            ("hosts.online", "Hosts en ligne", "hosts.online"),
            ("hosts.offline", "Hosts hors ligne", "hosts.offline"),
            ("hosts.pending", "Hosts à enrôler", "hosts.pending"),
            ("hosts.reboot_required", "Hosts à redémarrer", "hosts.reboot_required"),
            ("hosts.disk_low", "Hosts au disque presque plein", "hosts.disk_low"),
            ("updates.total", "Mises à jour en attente", "updates.total"),
            ("updates.security", "Mises à jour de sécurité en attente", "updates.security"),
            ("updates.containers", "Conteneurs à mettre à jour", "updates.containers"),
            ("jobs.running", "Opérations en cours", "jobs.running"),
            ("jobs.queued", "Opérations en file", "jobs.queued"),
            ("jobs.success_24h", "Opérations réussies en 24 h", "jobs.success_24h"),
            ("jobs.failed_24h", "Opérations en échec en 24 h", "jobs.failed_24h"),
            ("alerts.total", "Alertes ouvertes", "alerts.total"),
            ("alerts.critical", "Alertes critiques ouvertes", "alerts.critical"),
        ]:
            items.append(dependent(f"homeostat.{k}", label, f"$.{path}"))
        items += own_items(dependent, trigger, key)

        host_tags = tags("host", host_homeostat="{#NAME}")

        def proto(field, label, triggers=None, flag=False, missing=None, **more):
            item = dependent(
                f'homeostat.host.{field}["{{#ID}}"]', label,
                f"$.fleet[?(@.id == '{{#ID}}')].{field}.first()",
                steps=changed, item_tags=host_tags, before=f"{{#NAME}}{colon}",
                **(yes_no if flag else {}), **more,
            ) | ({"trigger_prototypes": triggers} if triggers else {})
            if missing is not None:
                item["preprocessing"][0] |= {"error_handler": "CUSTOM_VALUE", "error_handler_params": missing}
            return item

        def last(field, test):
            return f'last({key(f"homeostat.host.{field}[" + chr(34) + "{#ID}" + chr(34) + "]")}){test}'

        def since(field, delay):
            k = key(f'homeostat.host.{field}["{{#ID}}"]')
            # La valeur d'il y a {delay} doit exister : rien à l'installation du modèle.
            return f"min({k},{delay})>0 and last({k},#1:now-{delay})>0"

        # Silencieux en mode maintenance. Un serveur antérieur à 0.3.14 n'envoie pas ce champ : 0.
        def unless_maintenance(label, field, test, *more):
            return trigger(label, f"{last(field, test)} and {last('maintenance', '=0')}", *more)

        rule = {
            "uuid": uid(name, "lld", "homeostat.fleet"),
            "name": tr("Hosts suivis par Homeostat"),
            "type": "DEPENDENT",
            "key": "homeostat.fleet",
            "delay": "0",
            "filter": {
                "evaltype": "AND",
                "conditions": [
                    {"macro": "{#NAME}", "value": "{$HOMEOSTAT.HOST.MATCHES}", "formulaid": "A"},
                    {"macro": "{#NAME}", "value": "{$HOMEOSTAT.HOST.NOT_MATCHES}", "operator": "NOT_MATCHES_REGEX", "formulaid": "B"},
                ],
            },
            "description": tr("Un jeu d'éléments et d'alertes par host enrôlé."),
            "item_prototypes": [
                proto("online", "en ligne", flag=True),
                proto("maintenance", "en maintenance", flag=True, missing="0"),
                proto("updates", "mises à jour en attente"),
                proto("security_updates", "mises à jour de sécurité en attente", triggers=[
                    trigger("{#NAME} : mises à jour de sécurité en attente depuis {$HOMEOSTAT.SECURITY.DELAY}", since("security_updates", "{$HOMEOSTAT.SECURITY.DELAY}"), "WARNING"),
                ]),
                proto("containers", "conteneurs à mettre à jour"),
                proto("reboot_required", "redémarrage requis", flag=True, triggers=[
                    trigger("{#NAME} : redémarrage requis depuis {$HOMEOSTAT.REBOOT.DELAY}", since("reboot_required", "{$HOMEOSTAT.REBOOT.DELAY}"), "WARNING"),
                ]),
                proto("disk_low", "disque presque plein", flag=True),
                proto("last_patch_failed", "dernier patch en échec", flag=True),
                proto("docker_problem", "Docker attendu mais inutilisable", flag=True),
                proto("alerts", "alertes ouvertes"),
                proto("critical_alerts", "alertes critiques ouvertes"),
            ],
            "trigger_prototypes": [
                unless_maintenance("{#NAME} ne contacte plus Homeostat", "online", "=0", "AVERAGE", "Machine éteinte, réseau coupé ou agent arrêté."),
                unless_maintenance("{#NAME} : disque presque plein", "disk_low", "=1", "WARNING", "Un patch risque d'échouer faute de place."),
                unless_maintenance("{#NAME} : dernier patch en échec", "last_patch_failed", "=1", "AVERAGE", "Le journal complet est dans Homeostat, sur la fiche du host."),
                unless_maintenance("{#NAME} : Docker introuvable ou arrêté", "docker_problem", "=1", "WARNING", "La fiche du host, onglet Conteneurs, dit ce qui manque et comment y remédier."),
            ],
            "master_item": {"key": STATUS},
            "lld_macro_paths": [
                {"lld_macro": "{#GROUP}", "path": "$.group"},
                {"lld_macro": "{#ID}", "path": "$.id"},
                {"lld_macro": "{#NAME}", "path": "$.name"},
                {"lld_macro": "{#OS}", "path": "$.os"},
            ],
            "preprocessing": [step("JSONPATH", "$.fleet")],
        }
        if v8:
            del rule["delay"]

        fields = [
            (URL, UNSET, "Adresse de la console, sans / à la fin.", "Adresse d'Homeostat", "Homeostat", {}),
            (TOKEN, "", "Jeton de supervision, créé dans Homeostat, Intégrations, Zabbix.", "Jeton de supervision", "Homeostat", {"type": "SECRET_TEXT"}),
            *macros,
            ("{$HOMEOSTAT.SECURITY.DELAY}", "3d", "Délai avant d'alerter sur des mises à jour de sécurité en attente.", "Délai, mises à jour de sécurité", "Seuils", {}),
            ("{$HOMEOSTAT.REBOOT.DELAY}", "7d", "Délai avant d'alerter sur un redémarrage requis.", "Délai, redémarrage requis", "Seuils", {}),
            ("{$HOMEOSTAT.HOST.MATCHES}", ".*", "Noms des hosts à suivre (expression régulière).", "Hosts à suivre", "Filtres", {}),
            ("{$HOMEOSTAT.HOST.NOT_MATCHES}", "CHANGE_IF_NEEDED", "Noms des hosts à ignorer (expression régulière).", "Hosts à ignorer", "Filtres", {}),
        ]
        macro_list = []
        for n, (macro, value, text, label, section, more) in enumerate(fields):
            m = {"macro": macro, **more}
            if value:
                m["value"] = value
            m["description"] = tr(text)
            if v8:
                m["config"] = {"type": "TEXT", "priority": str(n + 1), "section_name": tr(section), "label": tr(label), "description": tr(text)}
                if section == "Homeostat":
                    m["config"]["required"] = "YES"
            macro_list.append(m)

        def graph(label, *series):
            colors = ["257DE0", "F47230", "0AAC23"]
            return {
                "uuid": uid(name, "graph", label),
                "name": tr(label),
                "graph_items": [
                    {"sortorder": str(n), "color": colors[n], "item": {"host": name, "key": k}} if n else {"color": colors[n], "item": {"host": name, "key": k}}
                    for n, k in enumerate(series)
                ],
            }

        graphs = [
            graph("Homeostat : mises à jour en attente", "homeostat.updates.total", "homeostat.updates.security", "homeostat.updates.containers"),
            graph("Homeostat : état des hosts", "homeostat.hosts.online", "homeostat.hosts.offline"),
        ]

        def widget(n, g):
            w = {
                "type": "graph",
                "x": str(36 * n), "width": "36", "height": "6",
                "fields": [
                    {"type": "GRAPH", "name": "graphid.0", "value": {"host": name, "name": g["name"]}},
                    {"type": "STRING", "name": "reference", "value": "AAAA" + "AB"[n]},
                ],
            }
            if not n:
                del w["x"]
            return w

        intro, setup = tr(intro), tr(setup)
        t = {
            "uuid": uid(name, "template"),
            "template": name,
            "name": tr(title),
            "description": Text(f"{intro}\n\n{setup}\n"),
        }
        if v8:
            t["wizard_ready"] = "YES"
            t["readme"] = Text(f"## {tr(title)}\n\n{intro}\n\n### {tr('Mise en place')}\n\n{setup}\n")
        t |= {
            "vendor": {"name": "Homeostat", "version": f"{version}-3"},
            "groups": [{"name": "Templates/Applications"}],
            "items": items,
            "discovery_rules": [rule],
            "tags": [{"tag": "class", "value": "software"}, {"tag": "target", "value": "homeostat"}],
            "macros": macro_list,
            "dashboards": [{
                "uuid": uid(name, "dashboard"),
                "name": "Homeostat",
                "pages": [{"widgets": [widget(n, g) for n, g in enumerate(graphs)]}],
            }],
            "valuemaps": [{
                "uuid": uid(name, "valuemap", "yes_no"),
                "name": tr("Oui / non"),
                "mappings": [{"value": "0", "newvalue": tr("Non")}, {"value": "1", "newvalue": tr("Oui")}],
            }],
        }
        return t, graphs

    def agent_item(name, k, label, **more):
        return {"uuid": uid(name, "item", k), "name": tr(label), "key": k} | more

    def native(dependent, trigger, key):
        n = "Homeostat natif"
        unit = "systemd.unit.info[{$HOMEOSTAT.SERVICE},ActiveState]"
        disk = "vfs.fs.size[{$HOMEOSTAT.DATA},pused]"
        return [
            agent_item(n, unit, "Service systemd", value_type="CHAR", trends="0", tags=tags("service"),
                       preprocessing=[step("DISCARD_UNCHANGED_HEARTBEAT", "10m")],
                       triggers=[trigger("Le service Homeostat est arrêté", f'last({key(unit)})<>"active"', "HIGH", "Voir « journalctl -u homeostat-server -n 50 » sur la machine.")]),
            agent_item(n, "proc.mem[,,,homeostat-server,rss]", "Mémoire utilisée", units="B", tags=tags("memory")),
            agent_item(n, "proc.cpu.util[,,,homeostat-server]", "Processeur utilisé", value_type="FLOAT", units="%", tags=tags("cpu")),
            agent_item(n, disk, "Disque des données, espace utilisé", value_type="FLOAT", units="%", delay="5m", tags=tags("storage"),
                       triggers=[trigger("Disque des données d'Homeostat presque plein", f"min({key(disk)},15m)>{{$HOMEOSTAT.DISK.MAX}}", "AVERAGE", "La base et les journaux d'Homeostat ne pourront bientôt plus être écrits.")]),
        ]

    def container(dependent, trigger, key):
        n = "Homeostat conteneur"
        info = "docker.container_info[{$HOMEOSTAT.CONTAINER},full]"
        stats = "docker.container_stats[{$HOMEOSTAT.CONTAINER}]"
        raw = dict(value_type="TEXT", history="0", trends="0", tags=tags("raw"))
        state, restarts = "homeostat.container.state", "homeostat.container.restarts"
        return [
            agent_item(n, info, "Conteneur (brut)", **raw),
            agent_item(n, stats, "Ressources du conteneur (brut)", **raw),
            dependent(state, "État du conteneur", "$.State.Status", master=info, component="container", value_type="CHAR", trends="0",
                      steps=[step("DISCARD_UNCHANGED_HEARTBEAT", "10m")],
                      triggers=[trigger("Le conteneur Homeostat n'est pas en marche", f'last({key(state)})<>"running"', "HIGH", "Voir « docker logs {$HOMEOSTAT.CONTAINER} » sur la machine.")]),
            dependent(restarts, "Redémarrages du conteneur", "$.RestartCount", master=info, component="container",
                      triggers=[trigger("Le conteneur Homeostat redémarre en boucle", f"max({key(restarts)},15m)-min({key(restarts)},15m)>2", "HIGH", "Voir « docker logs {$HOMEOSTAT.CONTAINER} » sur la machine.")]),
            dependent("homeostat.container.image", "Image du conteneur", "$.Config.Image", master=info, component="container", value_type="CHAR", trends="0",
                      steps=[step("DISCARD_UNCHANGED_HEARTBEAT", "1d")]),
            dependent("homeostat.container.memory", "Mémoire utilisée", "$.memory_stats.usage", master=stats, component="memory", units="B"),
            dependent("homeostat.container.cpu", "Processeur utilisé", "$.cpu_stats.cpu_usage.percent_usage", master=stats, component="cpu", value_type="FLOAT", units="%"),
        ]

    common = (
        "1. Dans Homeostat, Intégrations, Zabbix : créez le jeton de supervision.\n"
        "2. Liez ce modèle au host Zabbix de la machine qui héberge Homeostat.\n"
        f"3. Sur ce host, remplissez les macros {URL} et {TOKEN}. L'adresse et son port, 7272 par défaut, doivent être joignables depuis le serveur ou le proxy Zabbix.\n"
    )
    a, ga = template(
        "Homeostat natif", "Homeostat natif",
        "Serveur Homeostat installé avec le paquet Debian : service, ressources, et état de tout le parc.",
        common + "4. La machine doit avoir Zabbix agent 2 (état du service systemd).",
        native,
        [("{$HOMEOSTAT.SERVICE}", "homeostat-server.service", "Unité systemd du serveur.", "Service systemd", "Machine", {}),
         ("{$HOMEOSTAT.DATA}", "/var/lib/homeostat", "Dossier des données (data_dir).", "Dossier des données", "Machine", {}),
         ("{$HOMEOSTAT.DISK.MAX}", "90", "Occupation du disque des données à partir de laquelle alerter, en %.", "Disque des données, maximum (%)", "Seuils", {})],
    )
    b, gb = template(
        "Homeostat conteneur", "Homeostat conteneur",
        "Serveur Homeostat lancé avec Docker : conteneur, ressources, et état de tout le parc.",
        common + "4. La machine doit avoir Zabbix agent 2, et son utilisateur accès à Docker : « usermod -aG docker zabbix », puis redémarrage de l'agent.",
        container,
        [("{$HOMEOSTAT.CONTAINER}", "homeostat", "Nom du conteneur (container_name).", "Nom du conteneur", "Machine", {})],
    )
    return {
        "zabbix_export": {
            "version": version,
            "template_groups": [{"uuid": "a571c0d144b14fd4a87a9d9b2aa9fcd6", "name": "Templates/Applications"}],
            "templates": [b, a],
            "graphs": gb + ga,
        }
    }


files = {}
for v in ("7.0", "8.0"):
    for lang in LANGS:
        name = f"homeostat-zabbix-{v}{'' if lang == 'fr' else '-' + lang}.yaml"
        files[name] = yaml.safe_dump(build(v, lang), sort_keys=False, allow_unicode=True, width=10**6, indent=2)
for lang, text in sorted(missing):
    print(f"lang.json : pas de « {lang} » pour : {json.dumps(text, ensure_ascii=False)}", file=sys.stderr)
for text in sorted(set(TEXTS) - used):
    print(f"lang.json : texte inutilisé : {json.dumps(text, ensure_ascii=False)}", file=sys.stderr)
if missing or set(TEXTS) - used:
    sys.exit(1)
for name, text in files.items():
    (HERE / name).write_text(text, encoding="utf-8")
