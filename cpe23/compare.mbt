///|
#derive(Eq, Debug, ToJson)
pub(all) enum Relation {
  Disjoint
  Equal
  Subset
  Superset
}

///|
priv struct Pattern {
  prefix : Int32
  suffix : Int32
  core : String
}

///|
fn pattern(text : String) -> Pattern {
  let out = StringBuilder()
  let mut prefix = 0
  let mut suffix = 0
  let mut escape = false
  let mut started = false
  for ch in text {
    if escape {
      out.write_char(ch)
      escape = false
      started = true
    } else if ch == '\\' {
      escape = true
    } else if ch == '?' || ch == '*' {
      let width = if ch == '*' { 1024 } else { 1 }
      if started {
        suffix += width
      } else {
        prefix += width
      }
    } else {
      out.write_char(ch)
      started = true
    }
  }
  { prefix, suffix, core: out.to_string().to_lower(), }
}

///|
fn fits(source : Pattern, target : String) -> Bool {
  let extra = target.length() - source.core.length()
  if extra < 0 || extra > source.prefix + source.suffix {
    return false
  }
  let start = (extra - source.suffix).max(0)
  let end = extra.min(source.prefix) + source.core.length()
  target[start:end].contains(source.core)
}

///|
pub fn compare_value(source : Value, target : Value) -> Relation raise Invalid {
  if target is Text(word) {
    validate(word)
    let target_pattern = pattern(word)
    if target_pattern.prefix + target_pattern.suffix != 0 {
      raise Undefined("wildcard target")
    }
  }
  if source is Text(word) {
    validate(word)
  }
  match (source, target) {
    (Any, Any) | (Na, Na) => Equal
    (Any, _) => Superset
    (_, Any) => Subset
    (Na, _) | (_, Na) => Disjoint
    (Text(left), Text(right)) => {
      let src = pattern(left)
      let dest = pattern(right)
      if src.prefix + src.suffix == 0 && src.core == dest.core {
        Equal
      } else if fits(src, dest.core) {
        Superset
      } else {
        Disjoint
      }
    }
  }
}

///|
pub fn compare_wfn(source : Wfn, target : Wfn) -> Relation raise Invalid {
  let mut subset = false
  let mut superset = false
  let mut disjoint = false
  for index, value in source.fields {
    match compare_value(value, target.fields[index]) {
      Disjoint => disjoint = true
      Subset => subset = true
      Superset => superset = true
      Equal => ()
    }
  }
  if disjoint {
    Disjoint
  } else if subset && superset {
    raise Undefined("overlap without containment")
  } else if subset {
    Subset
  } else if superset {
    Superset
  } else {
    Equal
  }
}
