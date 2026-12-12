///|
#derive(@json.FromJson, ToJson)
pub struct Advisory {
  document : Document
  product_tree : ProductTree?
  vulnerabilities : Array[Vulnerability]?
}

///|
#derive(@json.FromJson, ToJson)
pub struct Document {
  acknowledgments : Array[Acknowledgment]?
  aggregate_severity : AggregateSeverity?
  category : String
  csaf_version : String
  distribution : Distribution?
  lang : String?
  notes : Array[Note]?
  publisher : Publisher
  references : Array[Reference]?
  source_lang : String?
  title : String
  tracking : Tracking
}

///|
#derive(@json.FromJson, ToJson)
pub struct Acknowledgment {
  names : Array[String]?
  organization : String?
  summary : String?
  urls : Array[String]?
}

///|
#derive(@json.FromJson(fields(ns(rename="namespace"))), ToJson(fields(ns(rename="namespace"))))
pub struct AggregateSeverity {
  ns : String?
  text : String
}

///|
#derive(@json.FromJson, ToJson)
pub struct Distribution {
  text : String?
  tlp : Tlp?
}

///|
#derive(@json.FromJson, ToJson)
pub struct Tlp {
  label : String
  url : String?
}

///|
#derive(@json.FromJson, ToJson)
pub struct Note {
  audience : String?
  category : String
  text : String
  title : String?
}

///|
#derive(@json.FromJson(fields(ns(rename="namespace"))), ToJson(fields(ns(rename="namespace"))))
pub struct Publisher {
  category : String
  contact_details : String?
  issuing_authority : String?
  name : String
  ns : String
}

///|
#derive(@json.FromJson, ToJson)
pub struct Reference {
  category : String?
  summary : String
  url : String
}

///|
#derive(@json.FromJson, ToJson)
pub struct Tracking {
  aliases : Array[String]?
  current_release_date : String
  generator : Generator?
  id : String
  initial_release_date : String
  revision_history : Array[Revision]
  status : String
  version : String
}

///|
#derive(@json.FromJson, ToJson)
pub struct Generator {
  date : String?
  engine : Engine
}

///|
#derive(@json.FromJson, ToJson)
pub struct Engine {
  name : String
  version : String?
}

///|
#derive(@json.FromJson, ToJson)
pub struct Revision {
  date : String
  legacy_version : String?
  number : String
  summary : String
}

///|
#derive(@json.FromJson, ToJson)
pub struct ProductTree {
  branches : Array[Branch]?
  full_product_names : Array[Product]?
  product_groups : Array[Group]?
  relationships : Array[Relationship]?
}

///|
#derive(@json.FromJson, ToJson)
pub struct Branch {
  branches : Array[Branch]?
  category : String
  name : String
  product : Product?
}

///|
#derive(@json.FromJson, ToJson)
pub struct Product {
  name : String
  product_id : String
  product_identification_helper : Helper?
}

///|
#derive(@json.FromJson, ToJson)
pub struct Helper {
  cpe : String?
  hashes : Array[HashSet]?
  model_numbers : Array[String]?
  purl : String?
  sbom_urls : Array[String]?
  serial_numbers : Array[String]?
  skus : Array[String]?
  x_generic_uris : Array[GenericUri]?
}

///|
#derive(@json.FromJson, ToJson)
pub struct HashSet {
  file_hashes : Array[FileHash]
  filename : String
}

///|
#derive(@json.FromJson, ToJson)
pub struct FileHash {
  algorithm : String
  value : String
}

///|
#derive(@json.FromJson(fields(ns(rename="namespace"))), ToJson(fields(ns(rename="namespace"))))
pub struct GenericUri {
  ns : String
  uri : String
}

///|
#derive(@json.FromJson, ToJson)
pub struct Group {
  group_id : String
  product_ids : Array[String]
  summary : String?
}

///|
#derive(@json.FromJson, ToJson)
pub struct Relationship {
  category : String
  full_product_name : Product
  product_reference : String
  relates_to_product_reference : String
}

///|
#derive(@json.FromJson, ToJson)
pub struct Vulnerability {
  acknowledgments : Array[Acknowledgment]?
  cve : String?
  cwe : Cwe?
  discovery_date : String?
  flags : Array[Flag]?
  ids : Array[Identifier]?
  involvements : Array[Involvement]?
  notes : Array[Note]?
  product_status : ProductStatus?
  references : Array[Reference]?
  release_date : String?
  remediations : Array[Remediation]?
  scores : Array[Score]?
  threats : Array[Threat]?
  title : String?
}

///|
#derive(@json.FromJson, ToJson)
pub struct Cwe {
  id : String
  name : String
}

///|
#derive(@json.FromJson, ToJson)
pub struct Flag {
  date : String?
  group_ids : Array[String]?
  label : String
  product_ids : Array[String]?
}

///|
#derive(@json.FromJson, ToJson)
pub struct Identifier {
  system_name : String
  text : String
}

///|
#derive(@json.FromJson, ToJson)
pub struct Involvement {
  date : String?
  party : String
  status : String
  summary : String?
}

///|
#derive(@json.FromJson, ToJson)
pub struct ProductStatus {
  first_affected : Array[String]?
  first_fixed : Array[String]?
  fixed : Array[String]?
  known_affected : Array[String]?
  known_not_affected : Array[String]?
  last_affected : Array[String]?
  recommended : Array[String]?
  under_investigation : Array[String]?
}

///|
#derive(@json.FromJson, ToJson)
pub struct Remediation {
  category : String
  date : String?
  details : String
  entitlements : Array[String]?
  group_ids : Array[String]?
  product_ids : Array[String]?
  restart_required : RestartRequired?
  url : String?
}

///|
#derive(@json.FromJson, ToJson)
pub struct RestartRequired {
  category : String
  details : String?
}

///|
#derive(@json.FromJson, ToJson)
pub struct Score {
  cvss_v2 : Cvss?
  cvss_v3 : Cvss?
  products : Array[String]
}

///|
#derive(@json.FromJson, ToJson)
pub struct Threat {
  category : String
  date : String?
  details : String
  group_ids : Array[String]?
  product_ids : Array[String]?
}
