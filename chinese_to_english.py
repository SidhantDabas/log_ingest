"""Chinese labels found in Bob calibration logs and their English equivalents."""

import re


chinese_to_english = {
    # Login and communication
    "连接耗时": "Connection time",
    "初始化I2C": "Initialize I2C",
    "I2C初始化耗时": "I2C initialization time",
    "等待返回值循环读取次数最多为": "Maximum number of read attempts while waiting for return value",
    "单次延时": "Delay per attempt",
    "等待返回值循环读取次数": "Number of read attempts while waiting for return value",
    "命令执行信息": "Command execution information",
    "telnet写命令耗时": "Telnet command write time",
    "telnet等待命令返回值耗时": "Telnet wait-for-response time",

    # Test information
    "开始测试": "Start test",
    "软件版本": "Software version",
    "当前测试台号": "Current test station number",
    "当前测试通道": "Current test channel number",
    "工位": "Workstation",
    "DCA通道": "DCA channel",
    "数据库名称": "Database name",

    # Initialization and setup
    "初始化测试设置": "Initialize test settings",
    "设置TxPo On": "Enable TxPo",
    "解除写保护": "Disable write protection",
    "码型设置": "Pattern configuration",
    "初始化设置完成": "Initialization completed",
    "耗时": "Elapsed time",
    "结束测试设置": "End test settings",
    "重新结束测试设置": "Retry ending test settings",
    "结束测试设置失败": "Failed to end test settings",
    "测试后写命令失败": "Failed to write command after testing",
    "测试总耗时": "Total test duration",
    "等待总耗时": "Total waiting time",

    # Receiver calibration
    "RxPo校准": "RxPo calibration",
    "接收校准点": "Receiver calibration point",
    "检查采样数据": "Check sampled data",
    "校准": "Calibration",
    "RxPo校准完成": "RxPo calibration completed",

    # RxLos debugging
    "RxLos调试": "RxLos debugging",
    "告警类型为": "Alarm type",
    "调试完成光衰设置为": "Attenuation setting after debugging",
    "调试完成": "Debugging completed",

    # Receiver sensitivity
    "接收灵敏度测试": "Receiver sensitivity test",
    "接收灵敏度合格": "Receiver sensitivity passed",
    "测试接收灵敏度实际耗时": "Actual receiver sensitivity test duration",
    "设置接收光强": "Set received optical power",
    "卡值方式测试": "Fixed-value test mode",
    "灵敏度测试时间要求": "Required sensitivity test duration",

    # Transmitter optical power
    "TxPo调试": "TxPo debugging",
    "单闭环": "Single closed-loop control",
    "计算调试": "Calculation-based debugging",
    "开启发光": "Enable laser emission",
    "软开启": "Soft enable",
    "关闭": "Disable",
    "关闭Aer": "Disable Aer",
    "关闭ModLut": "Disable ModLut",
    "APC调节时": "During APC adjustment",
    "调节完成": "Adjustment completed",
    "结果合格": "Result passed",
    "当前调试结果为": "Current debugging result",
    "TxPo调试完成": "TxPo debugging completed",

    # TxEr and margin
    "TxEr调试": "TxEr debugging",
    "及测试Margin": "and Margin testing",
    "测试前设置总耗时": "Total setup time before testing",
    "目标值": "Target value",
    "目标范围": "Target range",
    "调试前设置耗时": "Setup time before debugging",
    "先测试Er": "Test Er first",
    "写入经验值": "Write empirical values",
    "测试之前": "Before testing",
    "第1次读示波器": "First oscilloscope read",
    "读取耗时": "Read duration",
    "读ErSetDA耗时": "ErSetDA read duration",
    "读ErTrimDA耗时": "ErTrimDA read duration",
    "DCA读取": "DCA read",
    "调试合格": "Debugging passed",
    "范围": "Range",
    "TxEr调试完成": "TxEr debugging completed",
    "测试前": "Before testing",

    # Calibration and monitoring
    "TxPo校准": "TxPo calibration",
    "多点": "Multiple points",
    "精度检查": "Accuracy check",
    "监视精度合格范围": "Monitoring accuracy acceptable range",
    "TxPo校准完成": "TxPo calibration completed",
    "监视值测试": "Monitoring value test",
    "监视值": "Monitoring value",
    "测试合格": "Test passed",
    "当前值": "Current value",
    "合格范围": "Acceptable range",
    "监测点": "Monitoring point",
    "偏差": "Deviation",
    "接收光功率监控合格": "Received optical power monitoring passed",

    # Temperature, voltage and current
    "Temp监视值测试": "Temperature monitoring test",
    "Vcc监视值测试": "Supply voltage monitoring test",
    "Bias监视值测试": "Bias current monitoring test",
    "Temp监视值": "Temperature monitoring value",
    "Vcc监视值": "Supply voltage monitoring value",
    "Bias监视值": "Bias current monitoring value",
    "合格": "Passed",
    "不合格": "Failed",

    # Receiver overload
    "接收过载测试": "Receiver overload test",
    "光衰衰减到过载测试点": "Attenuate optical power to overload test point",
    "饱和度": "Saturation level",

    # Final operations
    "开启Bias Lut寻表功能": "Enable Bias LUT lookup function",
    "开启Bias Lut寻表功能失败": "Failed to enable Bias LUT lookup function",
    "失败": "Failed",
    "完成": "Completed",
    "测试": "Test",
    "接收": "Receiver",
    "发光": "Laser emission",
    "光强": "Optical power",
    "光衰": "Optical attenuation",
    "设置": "Setting",
    "当前": "Current",
    "实际": "Actual",
    "时间": "Time",
    "次数": "Count",
    "读取": "Read",
    "写入": "Write",
    "开启": "Enable",
    "等待": "Wait",
    "返回值": "Return value",
    "初始化": "Initialization",
    "命令": "Command",
    "信息": "Information",
    "端口": "Port",
    "设备": "Device",
    "寄存器": "Register",
}


_TRANSLATION_KEYS = tuple(sorted(chinese_to_english, key=len, reverse=True))
_NON_WORD_CHARACTERS = re.compile(r"[^A-Za-z0-9]+")


def translate_to_english(text: str) -> str:
    """Replace known Chinese phrases, preferring longer phrases over fragments."""
    for phrase in _TRANSLATION_KEYS:
        text = text.replace(phrase, chinese_to_english[phrase])
    return text


def normalize_english_name(text: str) -> str:
    """Translate known labels and convert the result to a stable snake_case key."""
    translated = translate_to_english(text)
    translated = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", translated)
    return _NON_WORD_CHARACTERS.sub("_", translated).strip("_").lower() or "unknown"
