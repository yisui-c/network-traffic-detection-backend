# -*- coding: utf-8 -*-
"""跨模块契约：特征顺序、标签映射、模型文件命名。

本文件由 A（算法工程师）维护，B 与 C 只读。改动必须先在群里说，
因为任何一处顺序错了，清洗、训练、推理三边会同时失效且极难排查。

数据来源：MachineLearningCVE/*.csv 实测表头（79 列 = 78 特征 + Label）。
"""
from __future__ import annotations

import hashlib
import json
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# CSV 原始列顺序。注意第 56 列与第 35 列同名（Fwd Header Length），
# pandas 读入会把第二次出现的重命名为 .1，此处保持一致。
RAW_FEATURE_ORDER: list[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Header Length.1",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]

# 特征数（含重名列）
N_FEATURES_RAW = len(RAW_FEATURE_ORDER)

# 全常量特征：7 个文件中取值恒定，训练前剔除，不参与建模
DROPPED_CONSTANT: list[str] = [
    "Bwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd PSH Flags",
    "Bwd URG Flags",
    "Fwd Avg Bulk Rate",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd URG Flags",
]

# 重复列，保留前者、删除后者
DROPPED_DUPLICATE: list[str] = ["Fwd Header Length.1"]

# 实际进模型的特征顺序 = 原始顺序 - 常量列 - 重复列
FEATURE_ORDER: list[str] = [
    c for c in RAW_FEATURE_ORDER
    if c not in DROPPED_CONSTANT and c not in DROPPED_DUPLICATE
]

N_FEATURES = len(FEATURE_ORDER)

# 15 个原始标签，实测样本数（合计 2,830,743）
# Web Attack 三类标签中的分隔符在原 CSV 里是 UTF-8 替换字符 U+FFFD，
# 不是普通连字符，读取时按下方原文匹配，不要手打成 "-"。
LABEL_SAMPLES: dict[str, int] = {
    "BENIGN": 2273097,
    "DoS Hulk": 231073,
    "PortScan": 158930,
    "DDoS": 128027,
    "DoS GoldenEye": 10293,
    "FTP-Patator": 7938,
    "SSH-Patator": 5897,
    "DoS slowloris": 5796,
    "DoS Slowhttptest": 5499,
    "Bot": 1966,
    "Web Attack � Brute Force": 1507,
    "Web Attack � XSS": 652,
    "Infiltration": 36,
    "Web Attack � Sql Injection": 21,
    "Heartbleed": 11,
}

# 标签到整数的固定映射，训练与推理必须共用
LABELS: list[str] = list(LABEL_SAMPLES)
LABEL_MAP: dict[str, int] = {name: i for i, name in enumerate(LABELS)}
IDX_TO_LABEL: dict[int, str] = {i: name for name, i in LABEL_MAP.items()}

# 粗粒度归并：15 类归为 9 族（含「正常」），用于告警分级
FAMILY: dict[str, str] = {
    "BENIGN": "正常",
    "DoS Hulk": "DoS",
    "PortScan": "扫描探测",
    "DDoS": "DDoS",
    "DoS GoldenEye": "DoS",
    "FTP-Patator": "暴力破解",
    "SSH-Patator": "暴力破解",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "Bot": "僵尸网络",
    "Web Attack � Brute Force": "Web攻击",
    "Web Attack � XSS": "Web攻击",
    "Infiltration": "渗透",
    "Web Attack � Sql Injection": "Web攻击",
    "Heartbleed": "漏洞利用",
}

# 风险等级，用于前端告警排序
RISK: dict[str, str] = {
    "正常": "低",
    "扫描探测": "低",
    "DoS": "高",
    "DDoS": "高",
    "暴力破解": "中",
    "僵尸网络": "高",
    "Web攻击": "中",
    "渗透": "高",
    "漏洞利用": "高",
}


# ============================================================================
# 路径约定
# ============================================================================
# 全部基于本文件自身位置推导，不依赖当前工作目录。
# C 用 uvicorn 从别的目录启动服务时，相对路径会找不到文件，所以这里一律返回绝对路径。

PROJECT_ROOT: Path = Path(__file__).resolve().parents[2]   # src/common/contracts.py -> 项目根

DATA_DIR: Path = PROJECT_ROOT / "data"                      # B 的产出都在这里
RAW_DATA_DIR: Path = PROJECT_ROOT / "MachineLearningCVE"    # 原始 CSV（不入库）
INTERIM_DIR: Path = DATA_DIR / "interim"                    # 中间过程，不入库
PROCESSED_DIR: Path = DATA_DIR / "processed"                # 清洗后数据

CLEAN_PARQUET: Path = PROCESSED_DIR / "clean.parquet"       # 布局 A：单文件 + split 列
TRAIN_PARQUET: Path = PROCESSED_DIR / "train.parquet"        # 布局 B：两个文件
TEST_PARQUET: Path = PROCESSED_DIR / "test.parquet"          # 布局 B：两个文件
SPLIT_INDEX: Path = DATA_DIR / "split_index.json"           # 划分元数据

MODEL_DIR: Path = PROJECT_ROOT / "models"                   # A 的产出
LOG_DIR: Path = PROJECT_ROOT / "logs"


def model_path(stem: str) -> Path:
    """模型文件路径：models/<算法名>_<版本>.joblib"""
    return MODEL_DIR / f"{stem}.joblib"


def metrics_path(stem: str) -> Path:
    """指标文件路径，与模型同名：models/<算法名>_<版本>.json"""
    return MODEL_DIR / f"{stem}.json"


def sha256_file(path: str | Path, chunk: int = 1 << 20) -> str:
    """文件 SHA256（字节级指纹）。

    只用于「确认传输没损坏」这类场景（网盘上传前后对比）。

    **不要用它判断两人手里的数据是不是同一份**：parquet 文件尾部存着写出时
    pyarrow 的版本号（footer 里的 created_by），B 用 pyarrow 26 写、A 用 15 重跑，
    数据一字不改，字节 SHA256 也不同。实测：把文件里的 "26.0.1" 改成 "15.0.2"
    （文件大小不变），读出来的 DataFrame 完全相同，sha256 却从 96ec6d32… 变成
    c6a1094c…。也就是说字节指纹只能证明「是同一个文件」，不能证明「是同一份数据」。
    """
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


# 指纹算法版本。改了哈希方式就+1：旧 json 里的 v1 指纹与新代码算出的值不同，
# 宁可让它们明确不一致，也不要两个不同口径的值被当成同一个。
# v1 → v2：由「按列拼接哈希」改为「逐行哈希后排序整体哈希」，使指纹对行序不敏感。
CONTENT_FP_VERSION = 2


def content_fingerprint(df: "Any") -> str:
    """数据内容指纹：只对「有哪些行、每行是什么」做哈希。

    与以下因素**全部无关**，这正是它要解决的问题：
      * 写出数据的程序版本 / 压缩方式 / 行组划分（字节 sha256 会变，它不变）
      * **行的先后顺序**（同一份数据打乱后仍是同一份）
      * 列的实际命名（B 的 `label` 与契约的 `Label` 视为同一列）
      * 多余的辅助列（`row_id` / `split` 不参与）

    与以下因素**有关**（必须有关，否则校验失去意义）：
      * 行数、特征列的顺序、任一特征值、任一标签值

    为什么必须对行序不敏感（踩过的坑）：
      B 侧 `export()` 拿到的是 `stratified_split()` 的输出，行序是打乱的；
      A 侧 `load_clean_data()` 从 clean.parquet 按 `split` 列切出来，行序是
      合并时的原始顺序。同一批数据，两侧行序天然不同。若指纹对行序敏感，
      B 重跑后 `load_clean_data()` 会立刻报「内容指纹不一致」，人明明没错
      却被判成数据被改过。做法是逐行哈希后排序再整体哈希——行序被排序抹平，
      行的多重集合完整保留。

    性能实测（68 特征 + 标签，201 万行）：建 frame 0.4s、逐行哈希 2.2s、
    排序 0.02s，合计约 2.6 秒。只在落盘与加载各算一次，可接受。
    """
    h = hashlib.sha256()
    h.update(f"v{CONTENT_FP_VERSION}:rows={len(df)}:cols={len(FEATURE_ORDER)}:".encode())

    # 特征列名按顺序参与哈希：两个人把特征顺序改乱也是必须报错的情况。
    for col in FEATURE_ORDER:
        if col not in df.columns:
            raise ValueError(f"算内容指纹时找不到特征列 {col!r}")
        h.update(col.encode("utf-8"))

    # 标签纳入指纹：特征一样但标签整体错位，同样是必须报错的严重情况。
    # 注意取的是固定字面 "label"，不是实际列名 —— load_clean_data 会把 B 的
    # "label" 改名成契约的 "Label"，若把列名也哈希进去，同一份数据只因改名
    # 就被判成不一致（踩过：正常路径直接报内容指纹不一致）。
    label_col = LABEL_COLUMN if LABEL_COLUMN in df.columns else "label"
    if label_col not in df.columns:
        raise ValueError("算内容指纹时找不到标签列（既无 'Label' 也无 'label'）")

    h.update(_sorted_row_hashes(df, label_col))
    return h.hexdigest()


def _sorted_row_hashes(df: "Any", label_col: str) -> bytes:
    """逐行哈希（68 特征 + 标签）后升序排序，抹平行序差异。"""
    import numpy as np
    import pandas as pd

    parts = {col: df[col].to_numpy(dtype="float64") for col in FEATURE_ORDER}
    parts["__label__"] = df[label_col].astype(str).to_numpy()
    row_hash = pd.util.hash_pandas_object(
        pd.DataFrame(parts), index=False
    ).to_numpy(dtype="uint64")
    return np.sort(row_hash).tobytes()


def pd_hash_rows(values: "Any") -> bytes:
    """单列的逐行哈希（bytes）。import 放在函数里，避免 contracts 模块顶层依赖 pandas。"""
    import pandas as pd

    return pd.util.hash_pandas_object(values, index=False).to_numpy().tobytes()


# ============================================================================
# 数据划分契约：data/split_index.json
# ============================================================================
# 约定（B 产出，A 和 C 只读）：
#   数据文件有两种布局，本契约同时支持，由 find_split_files() 自动识别：
#     * 布局 A（单文件）：data/processed/clean.parquet + 一列 SPLIT_COLUMN，
#       取值 SPLIT_TRAIN / SPLIT_TEST。
#     * 布局 B（两个文件）：data/processed/train.parquet + test.parquet。
#   两种布局的数据内容必须完全等价（同 68 维、同标签编码），只是装法不同。
#   B 实际交付的是布局 B，布局 A 保留给「想用单文件带 split 列」的场合。
#
#   split_index.json 只存元数据与校验值，供 A、C 确认「拿到的是同一份划分」。
#   实际字段随 B 的实现而定，故校验用「必需字段 + 可选指纹」的宽松口径：
#   缺 Clean 指纹时跳过指纹校验，但行数必须对得上——行数是最后的硬校验。

SPLIT_COLUMN = "split"

# 标签列名：契约统一用 "Label"（原始 CSV 就是这个名字）。
# B 的产出用 "label"，读进来时统一改名，避免下游每人写一套判断。
LABEL_COLUMN = "Label"
LABEL_COLUMN_ALIASES: tuple[str, ...] = ("label", "Label", " Label")
SPLIT_TRAIN = "train"
SPLIT_TEST = "test"
SPLIT_INDEX_VERSION = 1

# 划分元数据里必须有的键，缺任何一个都要报错而不是猜。
# 只要求「行数」这一组：B 无论怎么实现，train/test 行数是绕过指纹的硬校验。
# 其余（clean_sha256 / strategy / created_at ...）有则用、无则跳过，见 read_split_index。
SPLIT_META_REQUIRED: tuple[str, ...] = (
    "n_train",
    "n_test",
)

# 字段别名：不同实现给行数起不同名字，读的时候统一成 n_train / n_test。
# B 的 split.py 用的是 train_rows / test_rows，契约早期版本写的是 n_train / n_test。
SPLIT_META_ALIASES: dict[str, str] = {
    "train_rows": "n_train",
    "test_rows": "n_test",
    "total_rows": "n_total",
}

# 指纹字段：优先用内容指纹（跨布局、跨 pyarrow 版本可比），
# 旧的字节指纹 clean_sha256 只在没有 content_fp 时兜底，且会提示它为什么不可靠。
#   新：content_fp = {"train": "<sha>", "test": "<sha>"}
#   旧：clean_sha256 = "<clean.parquet 的字节 sha256>"
SPLIT_META_CONTENT_FP = "content_fp"
SPLIT_META_FINGERPRINT_KEYS: tuple[str, ...] = ("clean_sha256", "data_sha256")


def write_split_index(meta: dict[str, Any]) -> Path:
    """B 调用：写划分元数据。写之前自检必需字段。"""
    missing = [k for k in SPLIT_META_REQUIRED if k not in meta]
    if missing:
        raise ValueError(f"split_index.json 缺少必需字段: {missing}")
    if meta.get("n_total") is not None and meta["n_train"] + meta["n_test"] != meta["n_total"]:
        raise ValueError(
            f"划分数量对不上：train {meta['n_train']} + test {meta['n_test']} "
            f"!= total {meta['n_total']}"
        )

    SPLIT_INDEX.parent.mkdir(parents=True, exist_ok=True)
    SPLIT_INDEX.write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return SPLIT_INDEX


def find_split_files() -> tuple[Path, Path | None, str]:
    """识别数据布局，返回 (训练侧路径, 测试侧路径或 None, 布局名)。

    契约优先：clean.parquet（单文件 + split 列）是唯一正式布局，
    两个文件是 B 早期实现的过渡产物，只在 clean.parquet 缺失时兜底。
    反过来（旧布局优先）会有一个隐患：B 重新生成 clean.parquet 之后，
    旧的 train/test.parquet 还躺在 data/processed 里，调用方仍读旧文件，
    新契约等于没生效，而指纹校验因为 clean.parquet 存在反而会通过。
    """
    if CLEAN_PARQUET.exists():
        return CLEAN_PARQUET, None, "single-file"
    if TRAIN_PARQUET.exists() and TEST_PARQUET.exists():
        import warnings

        warnings.warn(
            f"正在读过渡布局的两个文件（{TRAIN_PARQUET.name} / {TEST_PARQUET.name}），"
            f"契约布局是 {CLEAN_PARQUET.name}。请让 B 重新跑 python -m src.data.preprocess。",
            RuntimeWarning,
            stacklevel=2,
        )
        return TRAIN_PARQUET, TEST_PARQUET, "two-files"
    raise FileNotFoundError(
        "没有找到清洗后的数据。两种布局都不存在：\n"
        f"  {TRAIN_PARQUET} + {TEST_PARQUET}  （B 的交付方式）\n"
        f"  {CLEAN_PARQUET}                    （带 split 列的单文件）\n"
        "先跑 B 的数据治理：python -m src.data.preprocess"
    )


def _verify_content_fp(meta: dict[str, Any], train, test) -> None:
    """按 content_fp 校验两份数据。记了指纹才校验。"""
    recorded = meta.get(SPLIT_META_CONTENT_FP)
    if not isinstance(recorded, dict):
        return

    actual = {"train": content_fingerprint(train), "test": content_fingerprint(test)}
    bad = [k for k in ("train", "test") if recorded.get(k) and recorded[k] != actual[k]]
    if not bad:
        return

    k = bad[0]
    raise ValueError(
        f"清洗后的数据与 split_index.json 记录的内容指纹不一致（{k} 侧），"
        "说明你手里的数据不是 B 产出的那一份。\n"
        f"  记录值: {recorded.get(k)}\n"
        f"  实际值: {actual[k]}\n"
        "三种常见原因：拿到的是别人重跑的另一份、原始 CSV 不同、"
        "或者数据被改过。请重新向 B 要一份，或自己在同一份原始数据上重跑 "
        "python -m src.data.preprocess。\n"
        "注意：这个校验只看数据值，与 pyarrow 版本无关，重跑得到的相同数据不会误报。"
    )


def _verify_byte_fp(meta: dict[str, Any]) -> None:
    """旧口径的字节指纹校验，只在没有 content_fp 时用。"""
    for key in SPLIT_META_FINGERPRINT_KEYS:
        recorded = meta.get(key)
        if not recorded or not CLEAN_PARQUET.exists():
            continue
        actual = sha256_file(CLEAN_PARQUET)
        if actual != recorded:
            raise ValueError(
                "清洗后数据与 split_index.json 记录的字节指纹不一致。\n"
                f"  记录值: {recorded}\n"
                f"  实际值: {actual}\n"
                "注意：字节指纹会把「用不同版本 pyarrow 重跑出的同一份数据」"
                "也判成不一致（文件尾部存了写出器版本号）。如果只是重跑过，"
                "数据内容其实没变，请让 B 补上 content_fp 这一项再校验。\n"
                "如果确实换了数据源，请重新向 B 要数据，不要沿用旧划分。"
            )


def read_split_index() -> dict[str, Any]:
    """A 和 C 调用：读划分元数据，并对一遍数据指纹（有指纹才校验）。"""
    if not SPLIT_INDEX.exists():
        raise FileNotFoundError(
            f"没有找到 {SPLIT_INDEX}。数据划分由 B 产出，"
            f"在 B 提交之前不要自己 train_test_split 重新划分。"
        )
    meta = json.loads(SPLIT_INDEX.read_text(encoding="utf-8"))
    # 别名归一：train_rows -> n_train 等，让不同实现的 json 都能读
    for alias, canonical in SPLIT_META_ALIASES.items():
        if canonical not in meta and alias in meta:
            meta[canonical] = meta[alias]

    missing = [k for k in SPLIT_META_REQUIRED if k not in meta]
    if missing:
        raise ValueError(
            f"{SPLIT_INDEX} 缺少必需字段: {missing}\n"
            f"  实际有的键: {sorted(meta)}\n"
            f"  可接受的别名: {SPLIT_META_ALIASES}"
        )

    # 指纹分两层：
    #   content_fp（新，推荐）—— 校验数据值，在 load_clean_data 里比，因为要读进内存；
    #   clean_sha256（旧）—— 校验 clean.parquet 字节，这里比，且没有 content_fp 时才用。
    if SPLIT_META_CONTENT_FP not in meta:
        _verify_byte_fp(meta)
    return meta


def load_clean_data():
    """A 和 C 调用：读清洗后数据，返回 (train_df, test_df)。

    自动识别 B 交付的两种布局，并用行数与 split_index.json 对账。
    """
    import pandas as pd

    meta = read_split_index()
    train_path, test_path, layout = find_split_files()

    if layout == "two-files":
        train = pd.read_parquet(train_path)
        test = pd.read_parquet(test_path)
    else:
        df = pd.read_parquet(train_path)
        if SPLIT_COLUMN not in df.columns:
            raise ValueError(
                f"单文件布局要求有 '{SPLIT_COLUMN}' 列，实际列里没有。"
            )
        counts = df[SPLIT_COLUMN].value_counts().to_dict()
        if set(counts) - {SPLIT_TRAIN, SPLIT_TEST}:
            raise ValueError(
                f"'{SPLIT_COLUMN}' 列只能取 {SPLIT_TRAIN!r} / {SPLIT_TEST!r}，"
                f"实际出现: {sorted(counts)}"
            )
        train = df[df[SPLIT_COLUMN] == SPLIT_TRAIN].drop(columns=[SPLIT_COLUMN])
        test = df[df[SPLIT_COLUMN] == SPLIT_TEST].drop(columns=[SPLIT_COLUMN])

    # 标签列统一改名：B 的产出叫 "label"，契约叫 "Label"
    for df in (train, test):
        if LABEL_COLUMN not in df.columns:
            for alias in LABEL_COLUMN_ALIASES:
                if alias in df.columns:
                    df.rename(columns={alias: LABEL_COLUMN}, inplace=True)
                    break
        if LABEL_COLUMN not in df.columns:
            raise ValueError(
                f"数据里找不到标签列。查过这些名字都不是列名: {LABEL_COLUMN_ALIASES}"
                f"\n  实际列名尾部: {list(df.columns[-6:])}"
            )

    # 行数是绕过指纹的硬校验：B 换实现也躲不过
    if len(train) != meta["n_train"] or len(test) != meta["n_test"]:
        raise ValueError(
            "实际行数与 split_index.json 记录不符：\n"
            f"  json : train {meta['n_train']} / test {meta['n_test']}\n"
            f"  数据 : train {len(train)} / test {len(test)}\n"
            f"  布局 : {layout}（{train_path.name}）"
        )

    # 内容指纹校验：确认拿到的是 B 那份数据，而不是别人重跑的另一份。
    # 只比数据值，与 pyarrow 版本、压缩方式无关。
    _verify_content_fp(meta, train, test)
    return train.reset_index(drop=True), test.reset_index(drop=True)


def new_split_meta(
    *,
    strategy: str,
    test_size: float,
    random_state: int,
    n_total: int,
    n_train: int,
    n_test: int,
    label_counts: dict[str, dict[str, int]],
    train: "Any | None" = None,
    test: "Any | None" = None,
) -> dict[str, Any]:
    """B 调用：按契约拼装一份划分元数据。

    `train` / `test` 传进来就顺便算内容指纹（推荐，两种布局都能比）；
    不传则只有字节指纹（旧口径，跨 pyarrow 版本不可比），并且会打警告。
    """
    meta: dict[str, Any] = {
        "version": SPLIT_INDEX_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "strategy": strategy,
        "test_size": test_size,
        "random_state": random_state,
        "n_total": n_total,
        "n_train": n_train,
        "n_test": n_test,
        "label_counts": label_counts,
        "split_column": SPLIT_COLUMN,
    }

    if train is not None and test is not None:
        meta[SPLIT_META_CONTENT_FP] = {
            "train": content_fingerprint(train),
            "test": content_fingerprint(test),
        }
    else:
        warnings.warn(
            "new_split_meta 没拿到 train/test，只能写字节指纹 clean_sha256。"
            "字节指纹会把「用不同版本 pyarrow 重跑出的同一份数据」判成不一致，"
            "建议把两个 DataFrame 传进来以生成 content_fp。",
            RuntimeWarning,
            stacklevel=2,
        )

    # 有 clean.parquet 就顺手记字节指纹（网盘传输后可比对损坏），没有也不影响
    if CLEAN_PARQUET.exists():
        meta["clean_sha256"] = sha256_file(CLEAN_PARQUET)
    return meta


# ============================================================================
# 模型文件契约：models/<算法名>_<版本>.joblib
# ============================================================================
# 里面装的是 dict 而不是裸模型。原因：光有模型对象不够——C 还需要知道
# 训练时用的是哪 68 个特征、标签顺序是什么、要不要额外的预处理。
# 裸模型会让 C 只能靠猜，一旦 A 换了特征顺序，C 的接口静默返回错标签。

MODEL_BUNDLE_VERSION = 1


def save_bundle(
    stem: str,
    model: Any,
    *,
    metrics: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> Path:
    """A 调用：把模型连同契约信息一起存盘，同时写同名指标文件。"""
    import joblib  # 延迟导入，C 只读契约常量时不必装 joblib

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    bundle: dict[str, Any] = {
        "version": MODEL_BUNDLE_VERSION,
        "stem": stem,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "features": list(FEATURE_ORDER),      # 入模的 68 维，顺序即列顺序
        "labels": list(LABELS),               # 15 类，顺序即 predict_proba 的列序
        "label_map": dict(LABEL_MAP),
        "family": dict(FAMILY),
        "risk": dict(RISK),
        "model": model,
        "metrics": metrics or {},
        "extra": extra or {},
    }
    path = model_path(stem)
    joblib.dump(bundle, path)

    if metrics is not None:
        metrics_path(stem).write_text(
            json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    return path


def load_bundle(stem: str) -> dict[str, Any]:
    """C 调用：加载模型并校验契约，对不上就报错，不要带着错的标签跑。"""
    import joblib

    path = model_path(stem)
    if not path.exists():
        raise FileNotFoundError(
            f"模型不存在: {path}\n"
            f"可用模型: {[p.stem for p in MODEL_DIR.glob('*.joblib')] or '无'}"
        )
    bundle = joblib.load(path)

    if not isinstance(bundle, dict):
        raise TypeError(
            f"{path} 里是裸模型而非 dict，不符合契约。"
            f"请让 A 用 contracts.save_bundle() 重新导出。"
        )
    if bundle.get("version") != MODEL_BUNDLE_VERSION:
        raise ValueError(
            f"模型契约版本不符：期望 {MODEL_BUNDLE_VERSION}，"
            f"实际 {bundle.get('version')}"
        )
    if list(bundle.get("features", [])) != list(FEATURE_ORDER):
        raise ValueError(
            "模型训练时用的特征与当前 FEATURE_ORDER 不一致，需要重新训练。"
        )
    return bundle


def predict(bundle: dict[str, Any], X) -> tuple[list[str], list[float]]:
    """C 调用：按契约出预测结果。

    X 的列顺序必须与 bundle['features'] 一致（A 训练时就是这个顺序）。
    返回 (标签名列表, 该标签的置信度列表)。

    注意：不能假设 predict_proba 的列数就是 15。训练集若缺某个类别（例如某次
    实验只用了部分数据，或交叉验证的某一折没有稀有类），sklearn 的 classes_
    只会包含实际出现过的类，列数随之变少。直接按位置取标签会张冠李戴，
    所以一律用 model.classes_ 反查。
    """
    model = bundle["model"]

    # 用 DataFrame 进来时，列名顺序必须与训练时一致。不校验的话 sklearn 只会在
    # 控制台甩一句 UserWarning 然后按位置算——列顺序颠倒也能算出一个数，
    # 这是个静默的错误结论。这里直接按列名对齐，顺序不对就报错。
    cols = getattr(X, "columns", None)
    if cols is not None:
        got = [str(k) for k in cols]
        if got != list(bundle["features"]):
            if sorted(got) == sorted(bundle["features"]):
                raise ValueError(
                    "输入列名与训练时一致但顺序不同。请按 bundle['features'] 的顺序取列："
                    "X = df[bundle['features']]"
                )
            missing = [k for k in bundle["features"] if k not in got]
            extra = [k for k in got if k not in bundle["features"]]
            raise ValueError(
                f"输入列与训练特征不一致：缺 {missing[:5]}，多 {extra[:5]}"
            )

    with warnings.catch_warnings():
        # 模型是用 numpy 训的，LightGBM 自动把列名记成 Column_0..367。
        # 传 DataFrame 时 sklearn 会为这个差异刷一条 UserWarning，
        # 但上面已经按列名校验过顺序，这条警告在这里没有信息量。
        warnings.filterwarnings("ignore", message=".*does not have valid feature names.*")
        proba = model.predict_proba(X)
    labels = bundle["labels"]

    classes = getattr(model, "classes_", None)
    if classes is None:
        # 模型没有 classes_（例如自定义封装），退化为按 LABELS 顺序解释
        mapping = list(range(len(labels)))
    else:
        mapping = [int(k) for k in classes]

    if len(mapping) != len(proba[0]):
        raise ValueError(
            f"predict_proba 返回 {len(proba[0])} 列，但 classes_ 有 {len(mapping)} 个，"
            f"无法确定列与标签的对应关系。请让 A 重新导出模型。"
        )
    if any(k < 0 or k >= len(labels) for k in mapping):
        raise ValueError(f"classes_ 含越界索引: {mapping}")

    names: list[str] = []
    conf: list[float] = []
    for row in proba:                      # 逐行取最大，numpy 数组和 list 都适用
        best = 0
        best_v = float(row[0])
        for j in range(1, len(row)):
            v = float(row[j])
            if v > best_v:
                best_v, best = v, j
        names.append(labels[mapping[best]])
        conf.append(best_v)
    return names, conf

