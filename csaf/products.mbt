///|
priv struct Catalog {
  definitions : Map[String, String]
  groups : Map[String, Array[String]]
  links : Map[String, Array[String]]
  used : Map[String, Bool]
  mut budget : Int32
  out : @base.Report
}

///|
fn Catalog::reference(self : Catalog, key : String, path : String) -> Unit {
  self.used[key] = true
  if !self.definitions.contains(key) {
    self.out.add("6.1.1", path, "Unresolved product reference")
  }
}

///|
fn Catalog::register_product(
  self : Catalog,
  product : Json,
  path : String,
) -> Unit {
  let key = @base.text(product, "product_id")
  if self.definitions.contains(key) {
    self.out.add("6.1.2", path + "/product_id", "Duplicate product ID")
  }
  self.definitions[key] = path
  let helper = @base.field(product, "product_identification_helper")
  let at = path + "/product_identification_helper"
  if helper is Null {
    self.out.add("6.2.16", at, "Product lacks an identification helper")
    return
  }
  if !(@base.field(helper, "purl") is Null) &&
    @base.purl(@base.text(helper, "purl")) is None {
    self.out.add("6.1.13", at + "/purl", "Invalid Package URL")
  }
  if !(@base.field(helper, "cpe") is Null) {
    let binding = @base.text(helper, "cpe")
    if binding.has_prefix("wfn:[") {
      self.out.add(
        "structure",
        at + "/cpe",
        "Expected CPE URI or formatted string",
      )
    }
    ignore(@cpe23.parse(binding)) catch {
      _ => self.out.add("structure", at + "/cpe", "Invalid CPE binding")
    }
  }
  for index, file in @base.items(helper, "hashes") {
    let hashes = @base.items(file, "file_hashes")
    let seen : Map[String, Bool] = Map([])
    for pos, entry in hashes {
      let pointer = at + "/hashes/\{index}/file_hashes/\{pos}"
      let alg = @base.text(entry, "algorithm")
        .to_lower()
        .replace_all(old="-", new="")
      if seen.contains(alg) {
        self.out.add(
          "6.1.25",
          pointer + "/algorithm",
          "Repeated hash algorithm",
        )
      }
      seen[alg] = true
      if @base.text(entry, "value").length() < 64 {
        self.out.add(
          "6.3.5",
          pointer + "/value",
          "Digest shorter than 64 characters",
        )
      }
      if pos == hashes.length() - 1 &&
        seen.length() == 1 &&
        (alg == "md5" || alg == "sha1") {
        self.out.add(
          if alg == "md5" {
            "6.2.8"
          } else {
            "6.2.9"
          },
          pointer + "/algorithm",
          "Weak digest without alternative",
        )
      }
    }
  }
}

///|
fn Catalog::branches(
  self : Catalog,
  tree : Json,
  prefix : String,
  depth : Int32,
  stage : Int32,
  bounds : @base.Limits,
) -> Unit {
  let sequence = ["vendor", "product_name", "product_version"]
  for index, branch in @base.items(tree, "branches") {
    let path = prefix + "/branches/\{index}"
    if depth > bounds.branches {
      self.out.add("limit.branches", path, "Product tree too deep")
      return
    }
    let category = @base.text(branch, "category")
    let name = @base.text(branch, "name").to_lower()
    let next = if sequence.get(stage) == Some(category) {
      stage + 1
    } else {
      stage
    }
    if category == "product_version_range" {
      self.out.add("6.3.10", path + "/category", "Prefer explicit versions")
      if !(name.has_prefix("vers:") &&
        name.split_once("/") is Some((scheme, range)) &&
        scheme.length() > 5 &&
        !range.is_empty() &&
        !name.contains(" ")) {
        self.out.add("6.2.18", path + "/name", "Expected vers range")
      }
    }
    if category == "product_version" {
      if [
          "<", ">", "after", "all", "before", "earlier", "later", "prior", "versions",
        ]
        .iter()
        .any(fn(token) {
          if token == "<" || token == ">" {
            name.contains(token)
          } else {
            name.split(" ").contains(token[:])
          }
        }) {
        self.out.add("6.1.31", path + "/name", "Range used as a single version")
      }
      if name.has_prefix("v") &&
        name.to_array().get(1) is Some(ch) &&
        ch.is_ascii_digit() {
        self.out.add("6.3.11", path + "/name", "Version prefixed with v")
      }
    }
    let product = @base.field(branch, "product")
    if !(product is Null) {
      if next != 3 {
        self.out.add(
          "6.3.9", path, "Expected vendor, product name and version in order",
        )
      }
      self.register_product(product, path + "/product")
    }
    self.branches(branch, path, depth + 1, next, bounds)
  }
}

///|
fn Catalog::check_links(self : Catalog) -> Unit {
  let state : Map[String, Int32] = Map([])
  for key, _ in self.links {
    let stack = [(key, false)]
    while stack.pop() is Some((current, closing)) {
      if closing {
        state[current] = 2
        continue
      }
      if state.get(current) == Some(1) {
        self.out.add(
          "6.1.3",
          self.definitions.get(current).unwrap_or("/product_tree"),
          "Circular relationship",
        )
        continue
      }
      if state.get(current) == Some(2) {
        continue
      }
      state[current] = 1
      stack.push((current, true))
      for child in self.links.get(current).unwrap_or([]) {
        stack.push((child, false))
      }
    }
  }
}

///|
fn catalog(tree : Json, bounds : @base.Limits, out : @base.Report) -> Catalog {
  let graph : Catalog = {
    definitions: Map([]),
    groups: Map([]),
    links: Map([]),
    used: Map([]),
    budget: bounds.nodes,
    out,
  }
  graph.branches(tree, "/product_tree", 1, 0, bounds)
  for index, product in @base.items(tree, "full_product_names") {
    graph.register_product(product, "/product_tree/full_product_names/\{index}")
  }
  let relations = @base.items(tree, "relationships")
  for index, rel in relations {
    let product = @base.field(rel, "full_product_name")
    graph.register_product(
      product,
      "/product_tree/relationships/\{index}/full_product_name",
    )
    graph.links[@base.text(product, "product_id")] = [
      @base.text(rel, "product_reference"),
      @base.text(rel, "relates_to_product_reference"),
    ]
  }
  if graph.definitions.length() > bounds.products {
    out.add("limit.products", "/product_tree", "Too many products")
  }
  for index, rel in relations {
    for key in ["product_reference", "relates_to_product_reference"] {
      graph.reference(
        @base.text(rel, key),
        "/product_tree/relationships/\{index}/\{key}",
      )
    }
  }
  graph.check_links()
  for index, group in @base.items(tree, "product_groups") {
    let key = @base.text(group, "group_id")
    let path = "/product_tree/product_groups/\{index}"
    if graph.groups.contains(key) {
      out.add("6.1.5", path + "/group_id", "Duplicate group ID")
    }
    let members = @base.strings(group, "product_ids")
    graph.groups[key] = members
    for pos, pid in members {
      graph.reference(pid, path + "/product_ids/\{pos}")
    }
  }
  graph
}

///|
fn Catalog::targets(
  self : Catalog,
  entry : Json,
  path : String,
) -> Map[String, Bool] {
  let result : Map[String, Bool] = Map([])
  for index, key in @base.strings(entry, "product_ids") {
    self.reference(key, path + "/product_ids/\{index}")
    result[key] = true
  }
  for index, key in @base.strings(entry, "group_ids") {
    guard self.groups.get(key) is Some(members) else {
      self.out.add("6.1.4", path + "/group_ids/\{index}", "Unresolved group")
      continue
    }
    if members.length() > self.budget {
      self.out.add("limit.groups", path, "Group expansion budget exceeded")
      return result
    }
    self.budget -= members.length()
    for product in members {
      result[product] = true
    }
  }
  result
}
