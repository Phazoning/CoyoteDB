use crate::errors::errors::CustomError;
use crate::sql_engine::engine::SQLEngine;
use super::config::DatabaseConfig;


pub struct DatabaseEngine {
    config: DatabaseConfig
}

impl DatabaseEngine {
    pub fn new_from_env() -> Result<Self, CustomError>{
        let config = match DatabaseConfig::new_from_env(false) {
            Ok(c) => {c}
            Err(e) => {
                return Err(e)
            }
        };

        let conf = DatabaseEngine{
            config: config,
        };

        return Ok(conf)
    }

    pub fn Query(query: &str) -> Result<(), CustomError> {
        let query_struct = match SQLEngine::parse_query(query){
            Ok(s) => s,
            Err(e) => return Err(e)
        };
        return Ok(())
    }   
}