#![cfg_attr(not(windows), allow(dead_code))]
//! Analyse de la sortie tabulaire de `winget upgrade` (en-têtes localisés acceptés).

#[derive(Debug, Clone, PartialEq)]
pub struct WingetRow {
    pub name: String,
    pub id: String,
    pub version: String,
    pub available: String,
    pub source: String,
}

fn clean_line(l: &str) -> String {
    // Les indicateurs de progression sont réécrits avec \r : on garde le dernier segment.
    let l = l.rsplit('\r').next().unwrap_or(l);
    // Supprime les séquences d'échappement ANSI éventuelles.
    let mut out = String::with_capacity(l.len());
    let mut chars = l.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for c2 in chars.by_ref() {
                    if c2.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Extrait les lignes du tableau (premier tableau uniquement : le second liste
/// les paquets « à cibler explicitement », ignorés).
pub fn parse_upgrade_table(output: &str) -> Vec<WingetRow> {
    let lines: Vec<String> = output.lines().map(clean_line).collect();
    let Some(sep) = lines
        .iter()
        .position(|l| l.trim().len() > 10 && l.trim().chars().all(|c| c == '-'))
    else {
        return vec![];
    };
    if sep == 0 {
        return vec![];
    }
    let header: Vec<char> = lines[sep - 1].chars().collect();
    // Début de chaque colonne = début de chaque mot de l'en-tête.
    let mut starts = vec![];
    let mut prev_space = true;
    for (i, c) in header.iter().enumerate() {
        if !c.is_whitespace() && prev_space {
            starts.push(i);
        }
        prev_space = c.is_whitespace();
    }
    if starts.len() < 4 {
        return vec![];
    }
    let mut rows = vec![];
    for l in &lines[sep + 1..] {
        let chars: Vec<char> = l.chars().collect();
        if l.trim().is_empty() || chars.len() < starts[3] {
            break;
        }
        let col = |i: usize| -> String {
            let s = starts[i];
            let e = starts
                .get(i + 1)
                .copied()
                .unwrap_or(chars.len())
                .min(chars.len());
            if s >= chars.len() {
                return String::new();
            }
            chars[s..e].iter().collect::<String>().trim().to_string()
        };
        let row = WingetRow {
            name: col(0),
            id: col(1),
            version: col(2),
            available: col(3),
            source: if starts.len() > 4 {
                col(4)
            } else {
                String::new()
            },
        };
        if row.id.is_empty() || row.id.contains(' ') {
            break;
        }
        rows.push(row);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_en() {
        let out = "   - \r   \\ \r\
Name                               Id                        Version       Available     Source
-----------------------------------------------------------------------------------------------
Mozilla Firefox (x64 fr)           Mozilla.Firefox           120.0         121.0         winget
7-Zip 23.01 (x64)                  7zip.7zip                 23.01         24.08         winget
2 upgrades available.
";
        let r = parse_upgrade_table(out);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].id, "Mozilla.Firefox");
        assert_eq!(r[0].available, "121.0");
        assert_eq!(r[1].name, "7-Zip 23.01 (x64)");
        assert_eq!(r[1].source, "winget");
    }

    #[test]
    fn parse_fr() {
        let out = "\
Nom                    ID                    Version   Disponible  Source
--------------------------------------------------------------------------
Notepad++ (64-bit x64) Notepad++.Notepad++   8.6.2     8.7.1       winget
1 mises à niveau disponibles.
";
        let r = parse_upgrade_table(out);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].id, "Notepad++.Notepad++");
        assert_eq!(r[0].version, "8.6.2");
    }

    #[test]
    fn parse_none() {
        assert!(
            parse_upgrade_table("No installed package found matching input criteria.").is_empty()
        );
    }
}
