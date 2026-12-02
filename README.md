# hprof 分析器（Java / Android 堆转储）

一个零依赖的 Go 程序：直接读 Android 设备上传的 `.hprof.gz`（zlib）或标准 `.hprof`，
自动识别编码变体，构建引用图、支配树与 retained size，跨快照找增长，输出可直接定位泄漏的报告。

```
./build.sh                              # 构建（本机 GO111MODULE=off，脚本已固定）
./hprof suspects testdata/sample103.hprof.gz
./hprof diff a.hprof.gz b.hprof.gz      # 两个快照之间谁在涨
```

本机实测：**9.3 MB 的 zlib 原始 dump（ART 1.0.3）→ 0.9 秒**解析出 828,820 个对象、
2,442,086 条引用、191.3 MB 活堆，并算出完整支配树。

---

## 一、结论先行（金字塔尖）

> **格式本身很简单，真正的成本和风险全在"变体"上。**
> 一个 HPROF 文件只有三层结构（header / record / heap 子记录），解析代码几百行；
> 但把同一份 dump 换个工具生成，字节序、id 宽度、记录头、字段顺序、甚至"数组有没有数据"
> 都会变。解析器必须**自动探测**这些维度，否则会在某个变体上静默产出完全错误的引用图。
>
> 而在格式之上，决定"能不能自动定位泄漏"的是：**引用图 → 支配树/retained → 跨快照增长**。
> 前两者回答"谁握着它"，第三层回答"它是不是泄漏"。单看一个 dump 只能看到"谁大"。

实测中得到验证的关键事实（每一条都值得单独记住）：

| # | 事实 | 后果 |
|---|---|---|
| 1 | 字节序**不固定**：`hprof-conv` 与 Android 恢复工具输出**大端**，部分写出端为小端 | 写死字节序 → 全盘乱码 |
| 2 | id 宽度（4/8）从 header 读，且**整个文件所有 id 宽度一致** | 写死 → 越界/错位 |
| 3 | Android 设备 dump 里**子记录会跨 segment**（按固定缓冲区刷新，常见正好 640 字节一段） | 按段独立解析 → 丢掉绝大多数数据 |
| 4 | Android 设备 dump 里 **primitive array 不带元素数据**（0x23 只有 id+元素数+类型） | 以为有数据 → 立刻脱轨 |
| 5 | ART 的实例体字段顺序是**子类字段在前、父类字段在后**（与 HotSpot 相反） | 顺序错 → 字节偏移整体错位，图结构全错（不是只错名字） |
| 6 | ART 把对象头的 klass 指针**建模成一个真实字段** `shadow$_klass_`（在 java.lang.Object 上，位于实例体末尾） | 不剔除 → 每条引用链都插入一跳无意义的 `ArrayList.shadow$_klass_` |
| 7 | 版本串**不能**作为布局依据：Android 恢复工具会把 "JAVA PROFILE 1.0.3" 写在标准布局的文件上 | 按版本串分支解析 → 误判 |

---

## 二、格式家族与三层结构

### 2.1 家族（按"谁写的"分，MECE）

| 家族 | 版本串 | 记录头 | heap 记录 | 备注 |
|---|---|---|---|---|
| HotSpot 1.0.1 | `JAVA PROFILE 1.0.1` | `tag + u4 timeDelta + u4 len` | `0x0C HEAP_DUMP` 单条 | 无时间戳 |
| **HotSpot 1.0.2** | `JAVA PROFILE 1.0.2` | 同上 | `0x1C HEAP_DUMP_SEGMENT` 分片 + `0x2C END` | header 带 u8 时间戳；JVM 主力 |
| **Dalvik/ART 1.0.3 short** | `JAVA PROFILE 1.0.3` | **`tag + u2 len`，无时间戳**（heap 记录例外：`+ u4 len`） | `0x1C` 分片 | 设备上传格式；`LOAD_CLASS` 少 2 个 u4；对象记录少 traceSerial；`CLASS_DUMP` 少 loader/signers/domain/reserved |
| Android 剥离变体 | 同 1.0.3 | 同 1.0.3 | 同 1.0.3 | **primitive array 无数据**；跨段；`shadow$_klass_` |
| 厂商私有 | `PHD`(J9)、SAP | — | — | 与 hprof 不兼容 |

### 2.2 三层结构

```
┌─ Header ───────────────────────────────────────────────────┐
│ "JAVA PROFILE 1.0.2\0" | u4 idSize | u8 timestamp(1.0.2)   │
├─ Record 流 ─────────────────────────────────────────────────┤
│ u1 tag | [u4 timeDelta] | u4/u2 length | body              │
│  0x01 STRING  0x02 LOAD_CLASS  0x05 STACK_TRACE            │
│  0x1C HEAP_DUMP_SEGMENT   0x2C HEAP_DUMP_END               │
├─ Heap 子记录（跨段连续！）──────────────────────────────────┤
│  Roots: 0xFF 0x01..0x08, Android: 0x89..0x8E, 0x90         │
│  Objects: 0x20 CLASS_DUMP 0x21 INSTANCE_DUMP               │
│           0x22 OBJ_ARRAY  0x23 PRIM_ARRAY  0xC3 NODATA      │
│           Android: 0xFE HEAP_DUMP_INFO                     │
└────────────────────────────────────────────────────────────┘
```

`instanceSize` 的语义（实测确认）：**= 8 字节对象头 + 字段字节 + long/double 对齐填充，
且不含 `shadow$_klass_`**。所以它与"字段宽度之和"天然不等，这**不是**解析错误。

---

## 三、用法

### 3.1 命令

| 命令 | 作用 |
|---|---|
| `verify <file>` | 结构报告：探测到的格式、记录普查、健全性检查、诊断 |
| `histogram <file>` | 按类型统计：retained / shallow / 实例数 / 占活堆比例 / 已死对象 |
| `suspects <file>` | 泄漏嫌疑排序 + **GC Root 持有链** + 判定理由 |
| `roots <file>` | GC Root 普查（含去重对象数） |
| `path -id 0x..` / `-class X` | 从 GC Root 到某个对象的**最短强引用链** |
| `class -class X` | 类的字段表解码结果（校验解析是否正确的利器） |
| `diff <a> <b>...` | 两个快照之间的增长排行 |
| `trend <a> <b> <c>...` | 多快照单调增长分析（泄漏的最强证据） |
| `json <file>` | 机器可读报告，供 CI / 分析服务消费 |

常用参数：`-top N`、`-platform android|jvm`、`-strict`（截断即失败）、
`-raw-fields`（保留 ART 合成字段）、`-no-field-names`（省内存）。
设 `HPROF_TRACE=1` 可打印格式探测候选与各阶段耗时。

### 3.2 实测输出

```
$ ./hprof histogram -top 6 testdata/sample103.hprof.gz
RETAINED       SHALLOW      COUNT           %HEAP GARBAGE    TYPE
134.1 MB       134.7 MB     14,125          70.1% 586.9 KB   byte[]
56.3 MB        23.9 KB      521             29.4% -          android.graphics.Bitmap
18.5 MB        105.5 KB     2,038            9.6% -          java.util.LinkedHashMap
18.2 MB        828.0 KB     26,495           9.5% 1.2 KB     java.util.LinkedHashMap$LinkedEntry
18.2 MB        3.4 KB       6                9.5% -          com.sina.weibo.feed.view.BigImageView
18.2 MB        32 B         2                9.5% -          android.graphics.Bitmap[]
```

`suspects` 会给出可核对的持有链，例如实测命中：

```
#3  java.lang.Object[]   retained 8.7 MB (6.6% of live heap)
    reference chain: ROOT_STICKY_CLASS → class com.bumptech.glide.Glide.glide
      → ...LruBitmapPoolV2.fairLock → ...GroupedLinkedMap$LinkedEntry.next → java.util.ArrayList
    - held by a static field on class com.bumptech.glide.Glide
```

这正是 Glide 图片池持有一批 `Bitmap`/`byte[]` 的形态——`byte[] 70% + Bitmap 29% +
BigImageView/Bitmap[] 链`，是 Android OOM 最典型的画像。

### 3.3 retained size 的口径（两个必须做对的地方）

1. **支配树**：retained = 支配子树浅大小之和。容器自身浅大小可能只有 48 字节，
   却握着 1.2 GB 业务对象——只有 retained 能表达"谁该负责"。
   实现用 **Lengauer–Tarjan**（近线性、精确）。先试过迭代式 Cooper–Harvey–Kennedy：
   在真实 93 万对象的堆上**一轮迭代就烧完 2.5 亿步预算且不收敛**——对象图不是控制流图，
   回边极多，所以最终弃用。
2. **类型 retained 不能简单求和**：被同类型对象支配的实例不再重复计入，
   否则一个链表会让自己的类型看起来比整个堆还大。同理，**不可达对象不计入**
   （它们已是垃圾），单独用 `GARBAGE` 列展示。

---

## 四、自动化定位泄漏：三层流水线

单看一个 dump 只能看到"谁大"。**泄漏 = 时间维度上的异常增长**，自动化必须分层：

```
第 0 层（成本≈0，常开）
  -XX:+HeapDumpOnOutOfMemoryError -XX:HeapDumpPath=... -XX:+ExitOnOutOfMemoryError
  定时 jcmd <pid> GC.class_histogram 采样（STW 仅几毫秒）→ 只存 (class, count, bytes) 时序
  JFR 常开：-XX:StartFlightRecording=settings=profile
      → jdk.OldObjectSample 直接给出"活过 N 分钟的对象的分配栈 + 年龄(objectAge)"
  第 0 层已经能解决大部分"自动定位分配点"，且开销 <1%

第 1 层（趋势发现，全自动）
  类直方图时序 → 单调性 + 斜率（最小二乘）→ 命中才进入第 2 层
  ./hprof trend dump1.gz dump2.gz dump3.gz

第 2 层（验尸，按需）
  触发 dump → ./hprof suspects / diff → 支配树 + 根路径 + 增长排行
  → 归档去重（同一泄漏的多次 dump 归并）、脱敏（hprof 含完整业务字段值！）

第 3 层（平台化）
  报告聚类 → 工单/告警 → 修复后回归验证（同一路径的 retained 是否下降）
```

判定规则（纯代码可判，透明可核对）：

| 规则 | 含义 |
|---|---|
| 某类型实例数在 3+ 快照上单调增长且 Δretained > 阈值 | 头号嫌疑 |
| 某对象 retained > 活堆 10%，且支配子树中 ≥90% 是同类型实例 | "容器吃掉了整个堆" |
| 最短根路径上出现 static 字段 / `ThreadLocal$ThreadLocalMap` / 自定义 ClassLoader | 定位到持有者 |
| 集合 `capacity/elements > 8` 或大量重复 String | 浪费 / 缓存无上限 |
| Android：Activity/Fragment/View/Bitmap 实例数 > 1 且被 static 持有 | 经典 Context 泄漏 |

**弱引用必须排除**：`referent` 这类边不保持对象存活，跟着走是自研工具最常见的误报源。

---

## 五、实现架构

```
cmd/hprof/main.go          CLI
internal/hprof/
  input.go      文件/gzip/zlib 输入（按魔数嗅探：Android 上传常是 zlib 却叫 .gz）
  detect.go     格式探测：字节序 × 方言 × 时间戳 × 数组数据，用真实子记录解析成功率打分
  dialect.go    方言定义（记录头宽度、是否带 traceSerial、数组是否带数据）
  source.go     字节源抽象（切片/流）+ 大小端
  parse.go      两遍扫描、段拼接(carry)、子记录长度测量与重同步
  records.go    对象/类/root 各记录的布局
  idmap.go      开放寻址 id→索引表（12 B/槽，替代 map[uint64]int32 的 ~50 B/条）
  model.go      Snapshot / Class / 类型聚合
  analysis.go   反向图、可达性、Lengauer–Tarjan 支配树、retained、根路径、类型聚合
  report.go     报告渲染 + JSON
  diff.go       快照差分与多快照趋势
```

三个设计要点：

1. **两遍扫描**。HPROF 的实例体是**位置编码**的，必须知道类的字段描述符才能解码，
   而真实 Android dump 里确实存在"实例先于其 CLASS_DUMP"的情况，所以第一遍专门收集
   类元数据，第二遍建图。
2. **段内子记录连续解析 + 携带(carry)**。先量出子记录长度再消费，因此能区分
   "被段边界截断"（留给下一段）与"真损坏"（单字节重同步），两者都不会毁掉整份 dump。
3. **内存按对象数算，不是按文件大小**。id 压缩成 u32 索引、引用图用
   `(EdgeStart, EdgeLen, EdgeTo)` 窗口、避免 Go map、递归改显式栈。
   实测 82.8 万对象 / 244 万引用约 100 MB 级内存。

---

## 六、hprof **不能**告诉你的事

- ❌ 分配点 / 分配栈（格式里定义了 `ALLOC_SITES` 却从未被 HotSpot 写过）→ 用 JFR
- ❌ native / off-heap / Metaspace / DirectByteBuffer 的堆外部分
- ❌ GC 次数、GC 耗时、存活代际、时间序列（一个文件 = 一个时刻）
- ✅ 有：对象、引用、浅大小、类元信息、GC Roots（含 Android 的 interned string 等）

Android 特有注意：`ROOT_INTERNED_STRING` 常指向**不在 app heap 里的对象**
（在 image/zygote heap），因此会产生大量 `<undefined>` 节点——这是 dump 的正常形态，
不是解析错误。`ROOT_STICKY_CLASS` 数量远大于类数（每个类被重复记录），是 ART 的写法。

---

## 七、这份实现是怎么被验证的

格式解析最容易"看起来对、其实全错"，所以项目里固化了几道机械校验：

1. **实例体精确铺满**：每个 INSTANCE_DUMP 的字段描述符之和必须**恰好**等于记录声明的字节数
   （实测 82.8 万实例，0 例外）。字段顺序/宽度错一个字节都会立刻暴露。
2. **`shadow$_klass_` 必须命中自身类**：抽样 8400 个实例，该字段的目标必须是对象自己的类对象，
   实测 **100%**。字段顺序假设就是靠这一条被推翻并修正的（修正前只有 0.8%）。
3. **两种读取路径互相印证**：直接读原始 zlib 1.0.3 dump，与经
   `recover_oomdump.py` + `hprof-conv` 转换后的标准 1.0.2 文件，解析结果**完全一致**
   （828,820 对象 / 2,442,086 引用 / 191.3 MB 活堆）。
4. **合成 dump 单元测试**：自建 7 种编码组合（大小端 × 标准/短方言 × 1.0.1/1.0.2/1.0.3 ×
   数组有无数据），并用 97 字节的段强行切开几乎每条记录，断言探测结果、
   支配关系（数组支配每个元素）、retained 数值与引用链的字段名。
   小端序就是这样抓出 `orderOf()` 比较字符串写错、导致**永远走大端**的 bug。

```
$ go test ./...          # 含真实 dump 回归（testdata 缺失时自动跳过）
ok  hprofanalyzer/internal/hprof
```

---

## 八、和现有流水线的关系

`~/tools/steven_tools/oom_parse_tool/` 现在的链路是
`*.hprof.gz → recover_oomdump.py → hprof-conv → MAT(人工)`。
本工具**可以直接读第一步的原始文件**，产出结构化结论：

```
weibo_oom_dump_*.hprof.gz ──► ./hprof suspects ──► 报告 / JSON → 告警、工单
                             ./hprof diff a b
```

即：省掉两步预处理与手工点 MAT；`recover_oomdump.py` 里那些"补零/改写记录头"的逻辑
（对应本文第二节的第 3、4 条坑）已经内建为自动探测。
`hprof-conv` 仍建议保留——当需要把 dump 交给 MAT 时还是要它。

## 九、目录

```
build.sh                 构建脚本（固定 GO111MODULE/CACHE）
hprof                    已构建的二进制
cmd/hprof/               CLI
internal/hprof/          解析与分折实现 + 测试
testdata/                真实样本（2 份 Android OOM dump，zlib）
```
