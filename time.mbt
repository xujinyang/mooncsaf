///|
fn decimal(value : StringView) -> Int32 {
  if !digits(value) {
    return -1
  }
  @string.parse_int(value, radix=10) catch {
    _ => -1
  }
}

///|
pub fn instant(value : String) -> String? {
  let size = value.length()
  if size < 20 || size > 64 || !value.iter().all(fn(ch) { ch.is_ascii() }) {
    return None
  }
  if value[4:5] != "-" ||
    value[7:8] != "-" ||
    value[10:11].to_lower() != "t" ||
    value[13:14] != ":" ||
    value[16:17] != ":" {
    return None
  }
  let year = decimal(value[:4])
  let month = decimal(value[5:7])
  let day = decimal(value[8:10])
  let hour = decimal(value[11:13])
  let minute = decimal(value[14:16])
  let second = decimal(value[17:19])
  let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
  let months = [
    31,
    if leap {
      29
    } else {
      28
    },
    31,
    30,
    31,
    30,
    31,
    31,
    30,
    31,
    30,
    31,
  ]
  if year < 1 ||
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > months[month - 1] ||
    hour < 0 ||
    hour > 23 ||
    minute < 0 ||
    minute > 59 ||
    second < 0 ||
    second > 59 {
    return None
  }
  let mut end = size - 1
  let mut offset = 0
  if value[end:].to_lower() != "z" {
    end = size - 6
    if end < 19 ||
      value[end + 3:end + 4] != ":" ||
      (value[end:end + 1] != "+" && value[end:end + 1] != "-") {
      return None
    }
    let hours = decimal(value[end + 1:end + 3])
    let minutes = decimal(value[end + 4:])
    if hours < 0 || hours > 23 || minutes < 0 || minutes > 59 {
      return None
    }
    offset = (hours * 60 + minutes) *
      (if value[end:end + 1] == "+" { 1 } else { -1 })
  }
  let mut fraction = ""
  if end > 19 {
    if value[19:20] != "." || !digits(value[20:end]) {
      return None
    }
    fraction = value[20:end].trim_end(chars="0").to_owned()
  }
  let prev = year - 1
  let mut days = prev * 365 + prev / 4 - prev / 100 + prev / 400 + day
  for index in 0..<(month - 1) {
    days += months[index]
  }
  let seconds = days.to_int64() * 86400L +
    (hour * 3600 + (minute - offset) * 60 + second).to_int64()
  Some(seconds.to_string().pad_start(12, '0') + "." + fraction.pad_end(44, '0'))
}
