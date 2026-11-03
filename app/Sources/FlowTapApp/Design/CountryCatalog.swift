import Foundation

enum CountryCatalog {
    private static let overrides: [String: String] = [
        "US": "美国",
        "JP": "日本",
        "SG": "新加坡",
        "CN": "中国",
        "HK": "中国香港",
        "TW": "中国台湾",
        "MO": "中国澳门",
        "GB": "英国",
        "DE": "德国",
        "FR": "法国",
        "NL": "荷兰",
        "KR": "韩国",
        "CA": "加拿大",
        "AU": "澳大利亚",
        "CH": "瑞士",
        "SE": "瑞典",
        "IE": "爱尔兰",
        "IN": "印度",
        "RU": "俄罗斯",
        "BR": "巴西",
        "IT": "意大利",
        "ES": "西班牙",
        "FI": "芬兰",
        "NO": "挪威",
        "MY": "马来西亚",
        "TH": "泰国",
        "VN": "越南",
        "PH": "菲律宾",
        "ID": "印度尼西亚",
        "AE": "阿联酋",
        "TR": "土耳其"
    ]

    static func chineseName(for code: String) -> String {
        let upper = code.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        if let name = overrides[upper] {
            return name
        }
        if upper.count == 2,
           let localized = Locale(identifier: "zh_Hans_CN").localizedString(forRegionCode: upper),
           !localized.isEmpty {
            return localized
        }
        return upper.isEmpty ? "未知" : upper
    }
}
