///|
#derive(Eq, Debug)
pub(all) enum Status {
  Affected
  NotAffected
  Fixed
  UnderInvestigation
  Conflict
}

///|
pub fn Status::label(self : Status) -> String {
  match self {
    Affected => "affected"
    NotAffected => "not_affected"
    Fixed => "fixed"
    UnderInvestigation => "under_investigation"
    Conflict => "conflict"
  }
}

///|
pub impl ToJson for Status with fn to_json(self) {
  Json::string(self.label())
}

///|
#derive(ToJson, Eq, Debug)
pub(all) struct VexStatement {
  format : String
  document_id : String
  publisher : String
  timestamp : String
  pointer : String
  product : String
  product_path : String
  vulnerability_id : String
  status : Status
  justification : String
  impact_statement : String
  action_statement : String
}
