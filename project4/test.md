# Project 4 Official Server Test Commands

這份文件整理每個題目在正式環境的測試指令。

正式 CTF server：

```bash
140.113.207.245
```

## Build

如果你要先產生可執行檔包裝器，先在專案根目錄執行：

```bash
make
```

## Online Tasks

### I-1 Shop

跑 `make` 產生的 wrapper：

```bash
uv run ./task_i1 140.113.207.245 30173
```

### I-2 Secure Random

跑 wrapper：

```bash
uv run ./task_i2 140.113.207.245 30171
```

### I-3 Simple Shell

跑 wrapper：

```bash
uv run ./task_i3 140.113.207.245 30172
```

### II-1 ret2Flag

跑 wrapper：

```bash
uv run ./task_ii1 140.113.207.245 30174
```

### II-2 agenthacker

跑 wrapper：

```bash
uv run ./task_ii2 140.113.207.245 30175
```

### II-3 Hard ROP

跑 wrapper：

```bash
uv run ./task_ii3 140.113.207.245 30176
```

## Local Task

### I-4 Magic Picture

這題不是連 server，而是分析本地檔案。

如果只是快速確認目前提交內容，可直接查看 writeup：

```bash
cat exploits/magic_picture_writeup.md
```

如果要實際檢測這題是否可重現，應該重新對題目檔案做一次分析。請把下面指令中的 `<path-to-challenge.zip>` 換成題目提供的檔案路徑。

1. 先確認檔案真實格式：

```bash
file /Users/harryp/Desktop/Courses/CSC/project4/project4/magicPicture/challenge.zip
```

預期應看到它其實是 `PNG image data`，而不是 zip。

1. 檢查 PNG 結尾後是否有額外資料：

```bash
xxd /Users/harryp/Desktop/Courses/CSC/project4/project4/magicPicture/challenge.zip | tail
```

預期可以在 `IEND` 後面看到 gzip 的 magic bytes，也就是 `1f8b`。

1. 重新抽出附加的 gzip 資料：

```bash
python3 - <<'PY'
from pathlib import Path

path = Path("/Users/harryp/Desktop/Courses/CSC/project4/project4/magicPicture/challenge.zip")
data = path.read_bytes()
marker = b'IEND\xaeB\x60\x82'
i = data.find(marker)
assert i != -1, "PNG IEND chunk not found"
Path("hidden.gz").write_bytes(data[i + len(marker):])
print("written hidden.gz")
PY
```

1. 解開 gzip，確認能拿到 flag：

```bash
gunzip -c hidden.gz
```

預期輸出：

```bash
FLAG{r1ckR0l1_1s_v3ry_g0od}
```

1. 測完後可清掉暫存檔：

```bash
rm -f hidden.gz
```

## Notes

- 所有 online exploit 都應該不需要額外互動，執行後直接印出 flag。
- 如果某題需要依賴 `make` 產生的 wrapper，請先確認專案根目錄已有 `task_i1` 到 `task_ii3` 這些檔案。
- Demo 前建議至少各跑一次正式 server，確認目前版本沒有壞掉。

