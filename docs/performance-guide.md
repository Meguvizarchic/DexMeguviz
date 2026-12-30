# 高效使用指南

本文回答三个问题：该用哪个入口、参数怎么给、哪些写法会白白变慢。语义边界以 [docs/contracts](contracts) 为准；Android 绑定的构建与接入见[绑定说明](../bindings/android/README.md)。

> **版本要求**：本文适用于 1.2.3。1.2.0 中 `ParallelDexQuery` 每次最多接受 64 条规则（超过会抛 `IllegalArgumentException`），融合查询也不会按 DEX 使用多线程；请先升级再采用 128 条的写法。变化与升级方法见[版本说明](release-notes-1.2.3.md)。

## 1. 先选入口

| 你的需要 | 用这个 | 结果强度 |
| --- | --- | --- |
| 一批候选方法（可带调用边），规则形状简单，1–16 条 | `NativeApkFastQuery`；重复查询再加 `CachedApkFastQuery` | 恒为 partial，不能证明“不存在” |
| 几十条方法规则，需要整个 APK 范围内的 coverage/decision，或后续还要查关系、展开、注解 | 打开一次 `AndroidApkSources`，再用 `MethodBatchQuery` 分批 | 对声明的静态范围可为完整 |
| 几十条方法规则，每个 DEX 单独处理就够，且希望内存占用低 | `ParallelDexQuery.mapAll` | 每个 DEX 内严格，来源范围为 incomplete |
| 已经有 DEX 字节 | `FastDexQuery`（快读）或 `NativeEngine.openRawDex`（严格） | 同上两类 |
| 需要取消、超时或分批取结果 | `startJob` 系列 | 与对应同步查询相同 |

快读器支持的条件是受限子集，不支持的形状在编译期明确报错，不会静默放宽。

## 2. 六条推荐做法

1. **规则放在一起查，不要逐条查。** 同一批普通方法规则会自动融合：全部方法只过一遍，解码共享，并按 DEX 使用最多 4 个线程。逐条查询时每条规则都要重新走一遍，即使单条查询也会按 DEX 使用多线程。
2. **快照只打开一次，用完再关。** 打开要解压并解析全部 DEX，是固定开销；所有批次、关系查询和方法检查共用同一个快照。只要后面可能用到整包，就从一开始直接打开整包，不要先用 `ParallelDexQuery` 查一遍再打开。
3. **每批最多 32 条；超过 32 条时让库来分批。** `MethodBatchQuery.planBatches` 把需要解码大量方法体的规则放进同一批，让它们共享解码；`ParallelDexQuery` 会在内部自动这样分批，结果仍按你给的顺序返回。
4. **`ParallelDexQuery` 一次把规则给全，最多 128 条。** 每多分一轮，全部 DEX 就要重新解压、复制、解析一遍。
5. **在前台、非主线程运行。** 调用是同步的。Android 可能把后台进程限制在部分核心上，耗时会明显变长；不要自行绑核，也不要给查询线程设低优先级。
6. **结果按 APK 身份缓存。** 同一 APK、同一规则集的结果不会变，宿主应持久化业务结果，仅在应用升级或 DEX 变化时重算。快读器可直接用 `CachedApkFastQuery`。

### 能进入融合的规则

整批规则都满足以下条件才会融合，否则整批退回逐条执行，结果相同但会变慢，也不另行报告：

- `relation` 为 `method_defs`，`intent` 为 `enumerate`；
- 没有 `order_by`、显式 `scope`、继承、展开、注解或方法类型条件；
- 批内不超过 32 条，来源不含 DEX 041。

要再用上按 DEX 的多线程，整批规则的方法体条件只能是字符串、调用和字段。所以**把带排序、注解、数值常量等条件的规则单独放一批**，不要混进普通规则里。`planBatches` 会自动把能融合和不能融合的规则分开。

### 让便宜的条件先执行

同一层 `all` 里的条件不按书写顺序执行，库会固定重排：先是 `all`、`any`、`not` 这类分组，再依次是名称、所属类、原型、返回类型、参数、标志，最后才是字符串、调用等方法体条件。这个顺序是查询身份的一部分，不会按耗时调整。

多数规则不用在意。只有 `prototype` 用 `contains` 时要注意：它要逐字查找，却排在返回类型和参数之前。把便宜的条件包进一层 `all`，它们就会先执行：

```json
{"all": [
  {"all": [{"kind": "normal"}, {"return_type": "V"}, {"param_count": {"min": 2, "max": 5}}]},
  {"prototype": {"op": "contains", "value": "Lcom/example/Binding;"}}
]}
```

命中的方法不变，但查询 ID 和工作量会变。在哔哩哔哩 8.90.2 上，一条真实规则这样改后工作量降到约五分之一；改之前它会超过 1 亿的工作量上限而失败。

## 3. 推荐写法：一次快照加批量查询

```java
static List<NativeEngine.QueryResult> queryAll(ApplicationInfo info, List<byte[]> rules) throws IOException {
    final long MIB = 1L << 20;
    int splits = info.splitSourceDirs == null ? 0 : info.splitSourceDirs.length;
    boolean[] splitAllowNoDex = new boolean[splits];
    Arrays.fill(splitAllowNoDex, true);                 // 资源 split 可能没有 DEX
    ApkFdLimits limits = new ApkFdLimits(
        1024 * MIB,                                     // Engine 总预算，见第 5 节
        512 * MIB, 512 * MIB, 512 * MIB,                // 单来源、单 APK、全部 APK
        64 * MIB, 512 * MIB,                            // 单个 DEX、全部 DEX
        100_000, 16 * MIB, 8 * MIB);                    // ZIP 条目数、中央目录、名称
    byte[][] given = rules.toArray(new byte[0][]);
    int[][] batches = MethodBatchQuery.planBatches(given);   // 只取决于规则，可缓存；最多 256 条
    NativeEngine.QueryResult[] all = new NativeEngine.QueryResult[given.length];
    // 预期摘要传 null 时，整包摘要与解压共用线程，打开更快；需要核对 APK 摘要时才传。
    try (AndroidApkSources.Opened opened = AndroidApkSources.open(info, false, splitAllowNoDex, null, limits)) {
        for (int[] indices : batches) {
            byte[][] batch = new byte[indices.length][];
            for (int i = 0; i < batch.length; i++) batch[i] = given[indices[i]];
            MethodBatchQuery.Result result = MethodBatchQuery.execute(opened.snapshot, batch, 4 * MIB, 100_000_000L);
            for (int i = 0; i < batch.length; i++) all[indices[i]] = result.get(i);   // 放回原来的位置
        }
    }
    return Arrays.asList(all);
}
```

- 批次是原子的：任何一条规则执行失败，整批抛出 `MethodBatchQuery.Failure`，不返回半批结果。`failureIndex` 指出是批内第几条（-1 表示无法归因），原规则是 `indices[failureIndex]`。可以把这条规则拿出来单独查，其余规则仍作为一批重试，不要整体退回逐条查询。
- 一批的规则 JSON 合计最多 1 MiB，候选合计最多 4096 行，重新分批会改变哪些规则同批。规则很大或 `max_results` 较大的规则较多时，合计可能超限而失败，这时改回原顺序或减少每批条数。
- 达到 `max_results` 不算失败，会正常返回，所以每个结果都要看 `executionStatus`、`coverage` 和 `decision`。
- 判断“唯一”时把 `max_results` 设为 2 或稍大即可，不必取回全部候选。

## 4. 推荐写法：逐 DEX 并行

```java
static TrustedApkDexSource.SourceSetResult<List<NativeEngine.QueryResult>> queryEachDex(File apk, List<byte[]> rules) throws Exception {
    final long MIB = 1L << 20;
    int workers = Math.max(2, Math.min(4, Runtime.getRuntime().availableProcessors()));
    TrustedApkDexSource.SourceSetLimits limits = new TrustedApkDexSource.SourceSetLimits(
        new TrustedApkDexSource.Limits(workers, 512, (int) (64 * MIB), 100_000, 512 * MIB, 512 * MIB, false),
        8, 512, 512 * MIB, 512 * MIB);
    List<ParallelDexQuery.Rule> parsed = new ArrayList<>();
    for (byte[] rule : rules) parsed.add(ParallelDexQuery.Rule.method(rule));   // 一次给全，最多 128 条
    return ParallelDexQuery.mapAll(
        Collections.singletonList(new TrustedApkDexSource.Input(apk, "base", false)),
        TrustedApkDexSource.Policy.TRUSTED_IMMUTABLE_APK, limits, parsed,
        64 * MIB, true, 4 * MIB, 100_000_000L,          // 每 worker 预算、融合、缓存字节、缓存工作
        (entry, snapshot, values) -> {
            List<NativeEngine.QueryResult> out = new ArrayList<>();
            for (ParallelDexQuery.RuleResult value : values) out.add(value.method());
            return out;
        });
}
```

- `fuseMethods` 传 `true`，否则每条规则单独执行。
- mapper 会在多个线程上同时运行，必须线程安全，且不能把 `snapshot` 带出去。需要检查方法调用等事实时，在 mapper 里趁快照打开时完成，不要事后重新打开 DEX。
- 核心预算最多为 worker 数乘以每 worker 预算，另有 Java 数组和 ZIP 内存。
- `TRUSTED_IMMUTABLE_APK` 表示由你保证 APK 在调用期间不变。

## 5. 内存预算怎么给

预算是上限，不是预分配；给小了只会报 `BudgetExceeded`，不会变慢。它也不等于进程实际内存（RSS）。

| 场景 | 样本 | 建议 |
| --- | --- | --- |
| 整个 APK 一个快照 | 35–38 个 DEX、共 260–299 MB，核心峰值约 843–895 MB | 1024 MiB（接口上限）；小应用可按解压后 DEX 总量的约 3.5 倍估算 |
| `ParallelDexQuery` | 90 条规则、最大 DEX 13.8 MB | 每 worker 64 MiB |

- 大应用若放不下整包快照，改用 `ParallelDexQuery`：任一时刻只保留每个 worker 手上的一个 DEX。
- 多个线程共用同一个 Engine 时，预算也共用，请留出余量。
- `cacheBytes` 和 `cacheWork` 只影响没有融合的规则，给 4 MiB 与 1 亿即可，调大通常没有收益。

### 线程数可以自己定

打开整包快照和同步查询（批量、单条与关系图）默认自动使用最多 4 个线程，异步 Job 不受影响。需要限制时，用 `ApkFdLimits` 带 `maxThreads` 的构造函数（C 接口为 `dmg_engine_set_max_threads_v1`）：`0` 自动，`1` 只用调用线程，`2`–`4` 为上限。结果不受影响。

同一台骁龙 8 Gen 2 真机前台、90 条规则、通过 C 接口测量，每档 5 次取中位数；测自 1.2.3 发布前较早的构建，只用来比较各档：

| 线程上限 | 打开加查询（9.19.0 / 8.90.2） | 进程内存峰值 RSS（9.19.0 / 8.90.2） |
| --- | --- | --- |
| 4 | 2243 / 2186 ms | 993 / 966 MB |
| 2 | 3715 / 3550 ms | 953 / 937 MB |
| 1 | 6115 / 5775 ms | 946 / 930 MB |

不并行只省约 36–47 MB，却慢约 2.7 倍：内存主要是整包的 DEX 与解析结果，不是并行产生的。所以：

- 一般保持默认。想少占 CPU 核心，或宿主已有自己的线程池时，再设为 `1` 或 `2`。
- 想明显降低内存，应改用 `ParallelDexQuery` 并减少 worker，它不会同时保留全部 DEX。

## 6. 应避免的写法

| 写法 | 代价 | 改为 |
| --- | --- | --- |
| 循环里逐条 `queryMethods` | 90 条规则在真机上慢约 4.5–4.7 倍 | `MethodBatchQuery` |
| 每条规则或每批重新打开 APK | 每次多约 0.5–0.6 s | 一个快照用到底 |
| 先用 `ParallelDexQuery` 查一遍，再打开整包补查 | APK 被解压、解析两遍；一个真实接入场景慢 27%–55%，内存峰值高 8%–11% | 直接打开整包，全部在同一个快照上查 |
| `ParallelDexQuery` 按 64 条分轮 | 90 条规则多约 0.8 s | 一次给全，最多 128 条 |
| 把排序、注解规则混进普通批次 | 整批失去融合 | 单独一批 |
| 只写方法体条件，不写已知的 `owner`、`name` 等 | 每个方法都可能要解码方法体 | 已知的元数据条件一并写上，先排除再解码 |
| `prototype` 的 `contains` 与返回类型、参数等条件写在同一层 | 对每个方法先逐字查找，大应用上可能超过工作量上限 | 便宜条件包进一层 `all`，见第 2 节 |
| 批次失败后整批逐条重试 | 退回最慢路径 | 只单独处理 `failureIndex` 指出的规则 |
| 把零候选直接记成“不存在” | 结论可能是错的 | 先看状态与 coverage；快读器恒为 partial |

## 7. 实测数据

一台骁龙 8 Gen 2 真机（Android 13、arm64），应用全程在前台，未触发过热限制，2026-12-30。90 条真实方法规则，数值为中位数。

### 1.2.0 与 1.2.3 整体对比

两版 AAR 通过相同的 Java 代码调用，按“旧、新、新、旧”交替运行，每版每个 APK 计 6 轮；包含 JNI 与 Java 对象转换。

| APK | 版本 | 打开整包快照 | 查 90 条规则（3 批） | 打开加查询 | `ParallelDexQuery` |
| --- | --- | --- | --- | --- | --- |
| 哔哩哔哩 9.19.0（36 个 DEX） | 1.2.0 | 4018.4 ms | 18711.8 ms | 22719.8 ms | 10923.6 ms |
| | 1.2.3 | 534.9 ms | 555.4 ms | 1090.7 ms | 1349.8 ms |
| | 倍数 | 7.5 | 33.7 | 20.8 | 8.1 |
| 哔哩哔哩 9.18.0（35 个 DEX） | 1.2.0 | 4120.4 ms | 18209.0 ms | 22330.8 ms | 11552.5 ms |
| | 1.2.3 | 553.1 ms | 561.8 ms | 1113.8 ms | 1419.0 ms |
| | 倍数 | 7.4 | 32.4 | 20.1 | 8.1 |
| 哔哩哔哩 8.90.2（38 个 DEX） | 1.2.0 | 3608.6 ms | 18588.3 ms | 22192.9 ms | 12195.0 ms |
| | 1.2.3 | 516.8 ms | 562.6 ms | 1079.4 ms | 1334.7 ms |
| | 倍数 | 7.0 | 33.0 | 20.6 | 9.1 |

- `ParallelDexQuery` 一列含解压、打开和查询；1.2.0 每轮 64 条（其上限），1.2.3 一次给全 90 条，都用 4 个 worker。
- 整包查询中，1.2.0 按原顺序每 32 条一批，1.2.3 用 `planBatches` 分批，取分批结果的耗时计入查询。
- 两版的候选结果逐行一致。各列分别取中位数，所以“打开加查询”不一定等于前两列之和。

### 同一版本内的写法对比

用上表同一个 AAR，在同一个快照上查 90 条规则，每个 APK 6 轮取中位数：

| APK | 批量查询 | 逐条 `queryMethods` | 倍数 |
| --- | --- | --- | --- |
| 哔哩哔哩 9.19.0 | 594.5 ms | 2714.8 ms | 4.6 |
| 哔哩哔哩 9.18.0 | 589.4 ms | 2628.7 ms | 4.5 |
| 哔哩哔哩 8.90.2 | 569.5 ms | 2695.1 ms | 4.7 |

- 两种写法的结果逐行一致，都通过 Java 接口测量。

`ParallelDexQuery` 分轮与一次给全，测自 1.2.3 发布前较早的构建，各 9 次，只用来比较两种写法：

| APK | 每轮 64 条 | 一次给全 |
| --- | --- | --- |
| 哔哩哔哩 9.19.0 | 3132.7 ms | 2318.1 ms |
| 哔哩哔哩 9.18.0 | 3228.3 ms | 2402.2 ms |
| 哔哩哔哩 8.90.2 | 3082.9 ms | 2318.4 ms |

### 先逐 DEX 再整包，与直接整包

同一台手机，在一个真实接入方（哔哩哔哩模块）的首次适配流程中测量：58 项查询、79 条规则、29 个关系图或实体计划。与上表使用同一个 AAR，含运行时绑定，每种写法 2 轮取平均。

| APK | 先逐 DEX、再打开整包 | 只打开一次整包 | 进程内存峰值 |
| --- | --- | --- | --- |
| 哔哩哔哩 9.19.0 | 2354.3 ms | 1520.7 ms | 1471 → 1327 MB |
| 哔哩哔哩 9.18.0 | 2229.8 ms | 1481.8 ms | 1463 → 1349 MB |
| 哔哩哔哩 8.90.2 | 3147.4 ms | 2478.4 ms | 1329 → 1236 MB |

- 只有所有规则都能逐 DEX 得出结论时，单独使用 `ParallelDexQuery` 才能省下打开整包的开销。
- 改流程后要核对最终业务结果，不要只比中间候选：两种流程若对候选过多的规则处理不同，中间候选可能不一样。

适用范围：

- 单台设备、单个应用的三个版本、一套规则；不含运行时绑定和业务处理，不能外推为其他设备或其他规则的耗时。

测自己的场景时：用前台应用跑，确认 cpuset 为 top-app；两种写法逐次交替并比较配对差值；同时核对结果一致，再谈快慢。

## 8. C ABI

同样的做法对应：`dmg_snapshot_open_apk_fds_v1` 打开一次，`dmg_multi_execute_v1` 每批最多 32 条并传 `DMG_MULTI_FUSE_METHOD_ENUM_V1`。不传这个标志就不会融合。规则超过 32 条时，先用 `dmg_multi_batch_order_v1` 取建议顺序再分批，并在 `out_fusable` 处另起一批。细节见 [multi-query-c-v1.md](contracts/multi-query-c-v1.md) 与 [apk-fd-source-set-v1-draft.md](contracts/apk-fd-source-set-v1-draft.md)。
