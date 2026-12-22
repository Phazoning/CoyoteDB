use crate::errors::errors::CustomError;

use super::structs::*;
use std::collections::HashMap;

pub struct SQLEngine {

}

impl SQLEngine {
    pub fn parse_query(query: &str) -> Result<QueryStruct, CustomError>{
        let level = OpLevels::Database;
        let query_kind = DatabaseQueryTypes::CreateTable;
        let parameters = CreateTableParameters{
            parameters: HashMap::new(),
        };
        let table: String = String::new();
        return Ok(QueryStruct::new_from_parameters(level, Box::new(query_kind), Box::new(parameters), table))
    }
}