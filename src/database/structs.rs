pub struct Tables {
    reference: map::Map<String, String>,
}

impl Tables {
    pub fn get_table(&self, table_name: &str) -> Option<Table> {
        match self.reference.get(table_name) {
            Some(file_path) => Some(Table { path: file_path.clone() }),
            None => None,
        }
    }
}

pub struct Table {
    path: String,
}

