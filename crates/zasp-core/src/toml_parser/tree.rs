//! Table path navigation and dotted-key insertion helpers for `toml_parser`.

use super::{TomlTable, TomlValue};

pub(crate) fn ensure_table(root: &mut TomlTable, path: &[String]) -> Result<(), String> {
    let mut cur = root;
    for seg in path {
        let entry = cur
            .entry(seg.clone())
            .or_insert_with(|| TomlValue::Table(TomlTable::new()));
        match entry {
            TomlValue::Table(tbl) => cur = tbl,
            TomlValue::Array(arr) => match arr.last_mut() {
                Some(TomlValue::Table(tbl)) => cur = tbl,
                _ => return Err(format!("'{seg}' is not a table")),
            },
            _ => return Err(format!("'{seg}' conflicts with a non-table value")),
        }
    }
    Ok(())
}

pub(crate) fn push_array_table(root: &mut TomlTable, path: &[String]) -> Result<(), String> {
    let Some((last, parents)) = path.split_last() else {
        return Err("empty array-of-tables path".to_string());
    };
    let mut cur = root;
    for seg in parents {
        let entry = cur
            .entry(seg.clone())
            .or_insert_with(|| TomlValue::Table(TomlTable::new()));
        match entry {
            TomlValue::Table(tbl) => cur = tbl,
            TomlValue::Array(arr) => match arr.last_mut() {
                Some(TomlValue::Table(tbl)) => cur = tbl,
                _ => return Err(format!("'{seg}' is not a table")),
            },
            _ => return Err(format!("'{seg}' conflicts with a non-table value")),
        }
    }
    let entry = cur
        .entry(last.clone())
        .or_insert_with(|| TomlValue::Array(Vec::new()));
    match entry {
        TomlValue::Array(arr) => {
            arr.push(TomlValue::Table(TomlTable::new()));
            Ok(())
        }
        _ => Err(format!("'{last}' is already defined as a non-array")),
    }
}

pub(crate) fn resolve_table_mut<'a>(
    root: &'a mut TomlTable,
    path: &[String],
) -> Result<&'a mut TomlTable, String> {
    let mut cur = root;
    for seg in path {
        match cur.get_mut(seg) {
            Some(TomlValue::Table(tbl)) => cur = tbl,
            Some(TomlValue::Array(arr)) => match arr.last_mut() {
                Some(TomlValue::Table(tbl)) => cur = tbl,
                _ => return Err(format!("'{seg}' is not an array of tables")),
            },
            _ => return Err(format!("table '{seg}' not found")),
        }
    }
    Ok(cur)
}

pub(crate) fn insert_dotted_key(
    table: &mut TomlTable,
    key_path: &[String],
    value: TomlValue,
) -> Result<(), String> {
    let Some((last, parents)) = key_path.split_last() else {
        return Err("empty key".to_string());
    };
    let mut cur = table;
    for seg in parents {
        let entry = cur
            .entry(seg.clone())
            .or_insert_with(|| TomlValue::Table(TomlTable::new()));
        match entry {
            TomlValue::Table(tbl) => cur = tbl,
            _ => return Err(format!("key '{seg}' conflicts with non-table value")),
        }
    }
    if cur.contains_key(last) {
        return Err(format!("duplicate key '{last}'"));
    }
    cur.insert(last.clone(), value);
    Ok(())
}
