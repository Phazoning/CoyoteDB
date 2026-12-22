use std::fs::{remove_dir_all, read_dir};
use crate::errors::errors::{CustomError, ErrorType};
use crate::sqlstructs::sqlrestrictions::SqlRestriction;
use crate::crypto_engine::engine::CryptoEngine;
use super::structs::{SetField, Column, ConstraintType};
use super::row::Row;

pub struct Table<'a> {
    path: String,
    crypto_engine: &'a CryptoEngine,
    columns: Vec<Column>,
    key: &'a [u8]
}

impl<'a> Table<'a> {

    pub fn fetch_table(path: String, key: &'a [u8], crypto: &'a CryptoEngine) -> Result<Self, CustomError> {

        let f_cols: Vec<Column> = Vec::new();

        let mut t = Self{
            path: path,
            crypto_engine: crypto,
            columns: f_cols,
            key: key
        };

        match t.load_columns() {
            Ok(_) => Ok(t),
            Err(e) => Err(e)
        }
    }

    pub fn new_from_values(path: String, key: &'a [u8], crypto: &'a CryptoEngine, columns: Vec<Column>) -> Self {
        Self{
            path: path,
            crypto_engine: crypto,
            columns: columns,
            key: key
        }
    }

    pub fn delete_table(path: String) -> Result<(), CustomError> {
        match remove_dir_all(path) {
            Ok(()) => Ok(()),
            Err(e) => Err(CustomError { err_type: ErrorType::FolderError, err_content: e.to_string() })
        }
    }

    pub fn load_columns(&mut self) -> Result<(), CustomError> {
        self.columns = match Column::read_columns_from_file(self.path.clone()) {
            Ok(columns) => {columns}
            Err(e) => {return Err(e)}
        };
        
        return Ok(())
    }

    pub fn add_column(&mut self, col: Column) -> Result<(), CustomError> {
        

        let table_rows = match self.get_rows(&[]) {
            Ok(rs) => rs,
            Err(e) => return Err(e)
        };

        for mut r in table_rows {
            match r.add_column(0, &self.crypto_engine, &self.key) {
                Ok(_) => {},
                Err(e) => return Err(e)
            }
        }

        self.columns.push(col);

        match self.write_columns() {
            Ok(_) => {},
            Err(e) => return Err(e)
        }


        Ok(())
    }

    pub fn write_columns(&mut self) -> Result<(), CustomError> {
        match Column::write_columns_to_file(&self.columns, format!("{}/.columnFile", &self.path)) {
            Ok(_) => Ok(()),
            Err(e) => Err(e)
        }
    }

    pub fn delete_column(&mut self, column_name: String) -> Result<(), CustomError> {

        let index = self.columns.iter().position(|e| e.name == column_name).unwrap();

        self.columns.pop_if(|n| n.name == column_name);

        let table_rows = match self.get_rows(&[]) {
            Ok(rs) => rs,
            Err(e) => return Err(e)
        };

        for mut r in table_rows {
            match r.remove_column(index, &self.crypto_engine, &self.key) {
                Ok(_) => {},
                Err(e) => return Err(e)
            }
        }

        return Ok(())
    }

    pub fn alter_rows(&mut self, alterations: &Vec<SetField>, conditions: &[Box<dyn SqlRestriction>]) -> Result<u128, CustomError> {
        let mut total_altered: u128 = 0;

        let table_rows = match self.get_rows(conditions) {
            Ok(rs) => rs,
            Err(e) => return Err(e)
        };

        for mut r in table_rows {
            for al in alterations {
                let index = self.columns.iter().position(|e| e.name == al.field).unwrap();
                match r.alter_field(index, al.value.clone(), self.crypto_engine, self.key){
                    Ok(_) => {},
                    Err(e) => return Err(e)
                }
            }

            total_altered += 1;
        }

        return Ok(total_altered)
    }

    pub fn create_row(&self, bytes:Vec<Vec<u8>> ) -> Result<(), CustomError>{
        match Row::create_row_from_bytes(self.get_path(), bytes, self.key) {
            Ok(_) => Ok(()),
            Err(e) => Err(e)
        }
    }

    pub fn get_rows(&self, conditions: &[Box<dyn SqlRestriction>]) -> Result<Vec<Row<'_>>, CustomError> {
        let mut ret: Vec<Row> = Vec::new();

        let files = match read_dir(&self.path) {
            Ok(d) => d,
            Err(e) => return Err(CustomError { err_type: ErrorType::FolderError, err_content: e.to_string() })
        };

        for f in files {
            let entry = match f {
                Ok(en) => en,
                Err(e) => return Err(CustomError { err_type: ErrorType::FileError, err_content: e.to_string() })
            };

            let path = entry.path().clone();

            if path.is_file() && path.extension().map_or(false, |e| e == "row"){
                let row = match Row::load_from_file(entry.path(), &self.crypto_engine, &self.columns, &self.key) {
                    Ok(r) => r,
                    Err(e) => return Err(e)
                };

                let mut pass_conds = true;

                for c in conditions {
                    pass_conds = match c.check(&row) {
                        Ok(p) => p && pass_conds,
                        Err(e) => return Err(e)
                    };
                }

                if pass_conds {
                    ret.push(row);
                }
            }  
        }

        Ok(ret)
    }

    pub fn delete_rows(&self, conditions: &[Box<dyn SqlRestriction>]) -> Result<u128, CustomError> {
        let mut total_deleted: u128 = 0;

        let table_rows = match self.get_rows(conditions) {
            Ok(rs) => rs,
            Err(e) => return Err(e)
        };

        for r in table_rows {
            match r.remove_row() {
                Ok(_) => {
                    total_deleted += 1
                },
                Err(e) => {return Err(e)}
            }
        }

        return Ok(total_deleted)
    }

    pub fn get_primary_keys(&self) -> Result<Vec<Vec<u8>>, CustomError> {

        let mut ret: Vec<Vec<u8>> = Vec::new();

        let table_rows = match self.get_rows(&[]) {
            Ok(rs) => rs,
            Err(e) => return Err(e)
        };

        let pk_index = self.columns.iter().position(|c| c.constraints.contains(&ConstraintType::PrimaryKey)).unwrap();

        for r in table_rows {
            let c_val = match r.get_column_value(pk_index) {
                Ok(v) => v,
                Err(e) => return Err(e)
            };

            ret.push(c_val);
        }

        return Ok(ret)

    }

    pub fn get_rows_field(&self, name: String) -> Result<Vec<Vec<u8>>, CustomError> {
        let mut ret: Vec<Vec<u8>> = Vec::new();

        let table_rows = match self.get_rows(&[]) {
            Ok(rs) => rs,
            Err(e) => return Err(e)
        };

        let mut field_index: usize = 0;

        for c in &self.columns {
            if c.name == name {
                break;
            } else {
                field_index += 1
            }
        }

        for r in table_rows {
            let c_val = match r.get_column_value(field_index) {
                Ok(v) => v,
                Err(e) => return Err(e)
            };

            ret.push(c_val);
        }

        return Ok(ret)
    }

    pub fn get_path(&self) -> String {
        return self.path.clone()
    }
    
}

#[cfg(test)]
mod test {

    use defer_rs::{defer};
    use std::io::Error;
    use std::fs::{create_dir, remove_dir_all};
    use std::io::{ErrorKind};
    use super::super::structs::{SetField, Column, ConstraintType};
    use super::*;
    use crate::sqlstructs::sqltypes::SqlTypes;

    const SAMPLETABLE: &'static str = "/tmp/temp_table";

    

    fn create_sample_columns() -> Vec<Column> {
        let mut c_0_cons: Vec<ConstraintType> = Vec::new();
        c_0_cons.push(ConstraintType::PrimaryKey);
        let mut c: Vec<Column> = Vec::new();

        c.push(Column { name: "test".to_string(), data_type: SqlTypes::UInt8, constraints: c_0_cons});
        return  c;
    }

    fn create_sample_additional_column() -> Column{
        let mut n_cols_cons: Vec<ConstraintType> = Vec::new();
        n_cols_cons.push(ConstraintType::Unique);
        return Column::new("additional".to_string(), SqlTypes::UInt8, n_cols_cons);
    }

    fn create_sample_table<'a>(crypto: &'a CryptoEngine, key: &'a [u8]) -> Result<Table<'a>, Error> {
        
        match create_dir(SAMPLETABLE) {
            Ok(_) => {},
            Err(e) => return Err(e)
            
        }

        let table = Table::new_from_values(SAMPLETABLE.to_string(), key, crypto, create_sample_columns());

        match Column::write_columns_to_file(&table.columns, format!("{}/.columns", SAMPLETABLE)){
            Ok(_) => {},
            Err(e) => return Err(Error::new(ErrorKind::NotFound, e.err_content))
        }

        return Ok(table)
    }

    fn create_sample_row_bytes() -> Vec<Vec<u8>> {
        let mut ret: Vec<Vec<u8>> = Vec::new();

        ret.push(Vec::new());
        return ret
    }

    fn create_sample_row_with_pk() -> Vec<Vec<u8>>{
        let mut ret: Vec<Vec<u8>> = Vec::new();

        let mut field: Vec<u8> = Vec::new();
        field.push(1 as u8);

        ret.push(field);

        return ret
    }

    fn create_sample_alteration() -> Vec<SetField> {
        let mut vals: Vec<u8> = Vec::new();

        vals.push(1);

        let mut als: Vec<SetField> = Vec::new();
        als.push(SetField { field: "additional".to_string(), value:  vals});
        return als;
    }

    fn create_sample_restrictions() -> Vec<Box<dyn SqlRestriction>>{
        let ret: Vec<Box<dyn SqlRestriction>> = Vec::new();

        return ret
    }

   

    //Table tests
    #[test]
    fn fetch_table_test(){
        let c_eng = CryptoEngine::new();
        let key = CryptoEngine::generate_key_AES256();

        defer!(remove_dir_all(SAMPLETABLE).unwrap());

        match create_sample_table(&c_eng, &key){
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to create sample table, {}", e.to_string())
            }
        }

        match Table::fetch_table(SAMPLETABLE.to_string(), &key, &c_eng){
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to fetch table, {}", e.err_content)
            }
        }
    }

    #[test]
    fn delete_table_test(){
        let c_eng = CryptoEngine::new();
        let key = CryptoEngine::generate_key_AES256();

        match create_sample_table(&c_eng, &key){
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to create sample table, {}", e.to_string())
            }
        }

        match Table::delete_table(SAMPLETABLE.to_string()) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to delete sampl table through function, {}", e.err_content)
            }
        }
        
    }

    #[test]
    fn add_column_test(){
        let c_eng = CryptoEngine::new();
        let key = CryptoEngine::generate_key_AES256();

        defer!(remove_dir_all(SAMPLETABLE).unwrap());

        let mut t = match create_sample_table(&c_eng, &key){
            Ok(t) => {t},
            Err(e) => {
                panic!("Unable to create sample table, {}", e.to_string())
            }
        };


        let n_col = create_sample_additional_column();

        match t.add_column(n_col) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to add new column, {}", e.err_content)
            }
        }
    }

    #[test]
    fn write_columns_test(){
        let c_eng = CryptoEngine::new();
        let key = CryptoEngine::generate_key_AES256();

        defer!(remove_dir_all(SAMPLETABLE).unwrap());

        let mut t = match create_sample_table(&c_eng, &key){
            Ok(t) => {t},
            Err(e) => {
                panic!("Unable to create sample table, {}", e.to_string())
            }
        };

        match t.write_columns() {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to write table's own columns, {}", e.err_content)
            }
        }
    }
    
    #[test]
    fn delete_column_test(){
        let c_eng = CryptoEngine::new();
        let key = CryptoEngine::generate_key_AES256();

        defer!(remove_dir_all(SAMPLETABLE).unwrap());

        let mut t = match create_sample_table(&c_eng, &key){
            Ok(t) => {t},
            Err(e) => {
                panic!("Unable to create sample table, {}", e.to_string())
            }
        };


        let mut n_cols_cons: Vec<ConstraintType> = Vec::new();
        n_cols_cons.push(ConstraintType::Unique);
        let n_col = Column::new("additional".to_string(), SqlTypes::UInt8, n_cols_cons);

        match t.add_column(n_col) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to add new column, {}", e.err_content)
            }
        }

        match t.delete_column("additional".to_string()) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to delete additional column, {}", e.err_content)
            }
        }
    }
    
    #[test]
    fn alter_rows_test(){
        let c_eng = CryptoEngine::new();
        let key = CryptoEngine::generate_key_AES256();

        defer!(remove_dir_all(SAMPLETABLE).unwrap());

        let mut t = match create_sample_table(&c_eng, &key){
            Ok(t) => {t},
            Err(e) => {
                panic!("Unable to create sample table, {}", e.to_string())
            }
        };


        let mut n_cols_cons: Vec<ConstraintType> = Vec::new();
        n_cols_cons.push(ConstraintType::Unique);
        let n_col = Column::new("additional".to_string(), SqlTypes::UInt8, n_cols_cons);

        match t.add_column(n_col) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to add new column, {}", e.err_content)
            }
        }

        match t.alter_rows(&create_sample_alteration(), &create_sample_restrictions()) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to alter rows, {}0", e.err_content)
            }
        }
    }
    
    #[test]
    fn create_row_test(){
        let c_eng = CryptoEngine::new();
        let key = CryptoEngine::generate_key_AES256();

        defer!(remove_dir_all(SAMPLETABLE).unwrap());

        let mut t = match create_sample_table(&c_eng, &key){
            Ok(t) => {t},
            Err(e) => {
                panic!("Unable to create sample table, {}", e.to_string())
            }
        };


        let mut n_cols_cons: Vec<ConstraintType> = Vec::new();
        n_cols_cons.push(ConstraintType::Unique);
        let n_col = Column::new("additional".to_string(), SqlTypes::UInt8, n_cols_cons);

        match t.add_column(n_col) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to add new column, {}", e.err_content)
            }
        }

        match t.create_row(create_sample_row_bytes()){
            Ok(_) => {}
            Err(e) => {
                panic!("Unable to create row, {}", e.err_content)
            }
        }
    }
    
    #[test]
    fn get_rows_test(){
        let c_eng = CryptoEngine::new();
        let key = CryptoEngine::generate_key_AES256();

        defer!(remove_dir_all(SAMPLETABLE).unwrap());

        let t = match create_sample_table(&c_eng, &key){
            Ok(t) => {t},
            Err(e) => {
                panic!("Unable to create sample table, {}", e.to_string())
            }
        };

        match t.create_row(create_sample_row_bytes()) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to create sample row, {}", e.err_content)
            }
        }

        match t.get_rows(&create_sample_restrictions()) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to fetch rows, {}", e.err_content)
            }
        }
    }
    
    #[test]
    fn delete_rows_test(){
        let c_eng = CryptoEngine::new();
        let key = CryptoEngine::generate_key_AES256();

        defer!(remove_dir_all(SAMPLETABLE).unwrap());

        let t = match create_sample_table(&c_eng, &key){
            Ok(t) => {t},
            Err(e) => {
                panic!("Unable to create sample table, {}", e.to_string())
            }
        };

        match t.create_row(create_sample_row_bytes()) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to create sample row, {}", e.err_content)
            }
        }

        match t.delete_rows(&create_sample_restrictions()) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to delete rows, {}", e.err_content)
            }
        }
    }
    
    #[test]
    fn get_primary_keys_test(){
        let c_eng = CryptoEngine::new();
        let key = CryptoEngine::generate_key_AES256();

        defer!(remove_dir_all(SAMPLETABLE).unwrap());

        let t = match create_sample_table(&c_eng, &key){
            Ok(t) => {t},
            Err(e) => {
                panic!("Unable to create sample table, {}", e.to_string())
            }
        };

        match t.create_row(create_sample_row_with_pk()) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to create sample row, {}", e.err_content)
            }
        }
        
        match t.get_primary_keys() {
            Ok(ks) => {
                if ks[0][0] != 1 as u8 { // only one row, one field, equals to 1 per creation function
                    panic!("Value {:?} was not the expected 1", ks[0])
                }
            },
            Err(e) => {
                panic!("Unable to get primary keys, {}", e.err_content)
            }
        }
    }
    
    #[test]
    fn get_rows_field_test(){
        let c_eng = CryptoEngine::new();
        let key = CryptoEngine::generate_key_AES256();

        defer!(remove_dir_all(SAMPLETABLE).unwrap());

        let t = match create_sample_table(&c_eng, &key){
            Ok(t) => {t},
            Err(e) => {
                panic!("Unable to create sample table, {}", e.to_string())
            }
        };

        match t.create_row(create_sample_row_with_pk()) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to create sample row, {}", e.err_content)
            }
        }
        
        match t.get_rows_field("test".to_string()) {
            Ok(ks) => {
                if ks[0][0] != 1 as u8 { // only one row, one field, equals to 1 per creation function
                    panic!("Value {:?} was not the expected 1", ks[0])
                }
            },
            Err(e) => {
                panic!("Unable to get primary keys, {}", e.err_content)
            }
        }
    }

}