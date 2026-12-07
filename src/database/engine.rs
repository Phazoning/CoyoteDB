use crate::errors::errors::CustomError;
use super::config::DatabaseConfig;
use super::structs::Tables;


pub struct DatabaseEngine {
    config: DatabaseConfig,
    tables: Tables
}

impl DatabaseEngine {
    fn new_from_env() -> Result<Self, CustomError>{
        let config = match DatabaseConfig::new_from_env() {
            Ok(c) => {c}
            Err(e) => {
                return Err(e)
            }
        };

        let database_tables = match Tables::new_from_path(&config.get_tables_path()) {
            Ok(t) => {t}
            Err(e) => {return Err(e)}
        };

        let conf = DatabaseEngine{
            config: config,
            tables: database_tables
        };

        return Ok(conf)
    }
}