package ipgeo

import "strings"

// ParseRegionStringWithCode 在 ParseRegionString 基础上提取 ISO 3166-1 alpha-2 国家码；
// 若原始记录未自带两位码，则基于 country / region 名称回退映射。
func ParseRegionStringWithCode(raw string) (country, region, city, isp, code string) {
	country, region, city, isp = ParseRegionString(raw)
	fields := strings.Split(raw, "|")
	if len(fields) >= 5 && isCountryCode(fields[4]) {
		code = strings.TrimSpace(fields[4])
	}
	if code == "" {
		code = ResolveCountryCode(country, region)
	}
	// 对中国特别行政区/台湾做细分，确保 🇭🇰 / 🇹🇼 / 🇲🇴 准确展示
	if code == "CN" {
		if sub := ResolveCountryCode(region, ""); sub != "" && sub != "CN" {
			code = sub
		}
	}
	return country, region, city, isp, code
}

// CountryFlagEmoji 将两位大写 ISO 3166-1 alpha-2 国家码转为区域指示符 emoji（如 "JP" -> "🇯🇵"）。
// 非法或空码返回空字符串。
func CountryFlagEmoji(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if !isCountryCode(code) {
		return ""
	}
	r1 := rune(0x1F1E6) + rune(code[0]-'A')
	r2 := rune(0x1F1E6) + rune(code[1]-'A')
	return string([]rune{r1, r2})
}

// ResolveCountryCode 根据国家/地区名（支持两位码、中文、英文）返回 ISO 两位国家码。
func ResolveCountryCode(country, region string) string {
	c := strings.TrimSpace(country)
	r := strings.TrimSpace(region)
	if isCountryCode(strings.ToUpper(c)) {
		return strings.ToUpper(c)
	}
	if c == "中国" || strings.EqualFold(c, "China") {
		if sub, ok := countryNameToCode[r]; ok {
			return sub
		}
		if sub, ok := countryNameToCode[strings.ToLower(r)]; ok {
			return sub
		}
		return "CN"
	}
	if code, ok := countryNameToCode[c]; ok {
		return code
	}
	if code, ok := countryNameToCode[strings.ToLower(c)]; ok {
		return code
	}
	return ""
}

var countryNameToCode = map[string]string{
	// 常见中文国家/地区名
	"中国":     "CN",
	"香港":     "HK",
	"中国香港":   "HK",
	"台湾":     "TW",
	"中国台湾":   "TW",
	"澳门":     "MO",
	"中国澳门":   "MO",
	"日本":     "JP",
	"韩国":     "KR",
	"新加坡":    "SG",
	"美国":     "US",
	"英国":     "GB",
	"德国":     "DE",
	"法国":     "FR",
	"荷兰":     "NL",
	"加拿大":    "CA",
	"澳大利亚":   "AU",
	"俄罗斯":    "RU",
	"印度":     "IN",
	"泰国":     "TH",
	"越南":     "VN",
	"马来西亚":   "MY",
	"印度尼西亚":  "ID",
	"菲律宾":    "PH",
	"土耳其":    "TR",
	"意大利":    "IT",
	"西班牙":    "ES",
	"瑞士":     "CH",
	"瑞典":     "SE",
	"挪威":     "NO",
	"芬兰":     "FI",
	"波兰":     "PL",
	"爱尔兰":    "IE",
	"巴西":     "BR",
	"阿根廷":    "AR",
	"墨西哥":    "MX",
	"南非":     "ZA",
	"阿联酋":    "AE",
	"以色列":    "IL",
	"乌克兰":    "UA",
	"卢森堡":    "LU",
	"奥地利":    "AT",
	"比利时":    "BE",
	"捷克":     "CZ",
	"丹麦":     "DK",
	"葡萄牙":    "PT",
	"罗马尼亚":   "RO",
	"保加利亚":   "BG",
	"希腊":     "GR",
	"新西兰":    "NZ",
	"智利":     "CL",
	"哥伦比亚":   "CO",
	"哈萨克斯坦":  "KZ",
	// 常见英文国家/地区名（小写）
	"china":          "CN",
	"hong kong":      "HK",
	"taiwan":         "TW",
	"macao":          "MO",
	"macau":          "MO",
	"japan":          "JP",
	"south korea":    "KR",
	"korea":          "KR",
	"singapore":      "SG",
	"united states":  "US",
	"usa":            "US",
	"united kingdom": "GB",
	"uk":             "GB",
	"germany":        "DE",
	"france":         "FR",
	"netherlands":    "NL",
	"canada":         "CA",
	"australia":      "AU",
	"russia":         "RU",
	"india":          "IN",
	"thailand":       "TH",
	"vietnam":        "VN",
	"malaysia":       "MY",
	"indonesia":      "ID",
	"philippines":    "PH",
	"turkey":         "TR",
	"italy":          "IT",
	"spain":          "ES",
	"switzerland":    "CH",
	"sweden":         "SE",
	"norway":         "NO",
	"finland":        "FI",
	"poland":         "PL",
	"ireland":        "IE",
	"brazil":         "BR",
	"argentina":      "AR",
	"mexico":         "MX",
	"south africa":   "ZA",
	"united arab emirates": "AE",
	"israel":         "IL",
	"ukraine":        "UA",
	"luxembourg":     "LU",
	"austria":        "AT",
	"belgium":        "BE",
	"czechia":        "CZ",
	"czech republic": "CZ",
	"denmark":        "DK",
	"portugal":       "PT",
	"romania":        "RO",
	"bulgaria":       "BG",
	"greece":         "GR",
	"new zealand":    "NZ",
	"chile":          "CL",
	"colombia":       "CO",
	"kazakhstan":     "KZ",
}

// CountryItem 表示单条国家/地区选项（ISO 3166-1 alpha-2 代码与展示名）。
type CountryItem struct {
	Code string `json:"code"`
	Name string `json:"name"`
}

// countryCodeToName 常见国家/地区代码到中文展示名的映射（港澳台单独成项）。
var countryCodeToName = map[string]string{
	"CN": "中国大陆",
	"HK": "中国香港",
	"TW": "中国台湾",
	"MO": "中国澳门",
	"JP": "日本",
	"KR": "韩国",
	"SG": "新加坡",
	"US": "美国",
	"GB": "英国",
	"DE": "德国",
	"FR": "法国",
	"NL": "荷兰",
	"CA": "加拿大",
	"AU": "澳大利亚",
	"RU": "俄罗斯",
	"IN": "印度",
	"TH": "泰国",
	"VN": "越南",
	"MY": "马来西亚",
	"ID": "印度尼西亚",
	"PH": "菲律宾",
	"TR": "土耳其",
	"IT": "意大利",
	"ES": "西班牙",
	"CH": "瑞士",
	"SE": "瑞典",
	"NO": "挪威",
	"FI": "芬兰",
	"PL": "波兰",
	"IE": "爱尔兰",
	"BR": "巴西",
	"AR": "阿根廷",
	"MX": "墨西哥",
	"ZA": "南非",
	"AE": "阿联酋",
	"IL": "以色列",
	"UA": "乌克兰",
	"LU": "卢森堡",
	"AT": "奥地利",
	"BE": "比利时",
	"CZ": "捷克",
	"DK": "丹麦",
	"PT": "葡萄牙",
	"RO": "罗马尼亚",
	"BG": "保加利亚",
	"GR": "希腊",
	"NZ": "新西兰",
	"CL": "智利",
	"CO": "哥伦比亚",
	"KZ": "哈萨克斯坦",
}

// CountryNameByCode 返回国家/地区代码对应的中文展示名（未知则返回空）。
func CountryNameByCode(code string) string {
	return countryCodeToName[strings.ToUpper(strings.TrimSpace(code))]
}
