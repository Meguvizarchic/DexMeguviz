-keep class io.github.jichuo1.dexmeguviz.NativeEngine { *; }
-keep class io.github.jichuo1.dexmeguviz.NativeEngine$* { *; }
# Selected-only JNI entry and JNI-created failure object.
-keep class io.github.jichuo1.dexmeguviz.FastDexQuery { *; }
-keep class io.github.jichuo1.dexmeguviz.FastDexQuery$* { *; }
-keep class io.github.jichuo1.dexmeguviz.GraphResult { static io.github.jichuo1.dexmeguviz.GraphResult decode(byte[]); }
-keep class io.github.jichuo1.dexmeguviz.UseGraphResult { static io.github.jichuo1.dexmeguviz.UseGraphResult decode(byte[]); }
-keep class io.github.jichuo1.dexmeguviz.AdvancedResult { static io.github.jichuo1.dexmeguviz.AdvancedResult decode(byte[]); }
-keep class io.github.jichuo1.dexmeguviz.MethodTypeResult { static io.github.jichuo1.dexmeguviz.MethodTypeResult decode(byte[]); }

# v5 copied expand wire; NativeEngine nested Job types use the rule above.
-keep class io.github.jichuo1.dexmeguviz.ExpandResult { static io.github.jichuo1.dexmeguviz.ExpandResult decode(byte[]); }

-keep class io.github.jichuo1.dexmeguviz.MethodCallsResult { static io.github.jichuo1.dexmeguviz.MethodCallsResult decode(byte[]); }

# Scoped input-range wrapper and JNI-created private constructors.
-keep class io.github.jichuo1.dexmeguviz.ScopedMethodQuery { *; }
-keep class io.github.jichuo1.dexmeguviz.ScopedMethodQuery$* { *; }

-keep class io.github.jichuo1.dexmeguviz.MethodParametersResult { static io.github.jichuo1.dexmeguviz.MethodParametersResult decode(byte[]); }
# Static annotation query JNI entry and target/limit types.
-keep class io.github.jichuo1.dexmeguviz.Annotations { *; }
-keep class io.github.jichuo1.dexmeguviz.Annotations$* { *; }

# Static source-byte JNI entry.
-keep class io.github.jichuo1.dexmeguviz.DexSourceExport { *; }

-keep class io.github.jichuo1.dexmeguviz.OpcodeQuery { *; }

# Explicit source-slot opcode wrapper and JNI-created result.
-keep class io.github.jichuo1.dexmeguviz.ScopedOpcodeQuery { *; }
-keep class io.github.jichuo1.dexmeguviz.ScopedOpcodeQuery$* { *; }

# Stream-export JNI entry.
-keep class io.github.jichuo1.dexmeguviz.DexStreamExport { *; }

# Explicit static class annotation query JNI entry.
-keep class io.github.jichuo1.dexmeguviz.ClassAnnotationQuery { *; }

# Declared static input slots for v24 class annotations.
-keep class io.github.jichuo1.dexmeguviz.ScopedClassAnnotationQuery { *; }
-keep class io.github.jichuo1.dexmeguviz.ScopedClassAnnotationQuery$* { *; }

# v25 class annotation string JNI entries and scoped result.
-keep class io.github.jichuo1.dexmeguviz.ClassAnnotationStringQuery { *; }
-keep class io.github.jichuo1.dexmeguviz.ScopedClassAnnotationStringQuery { *; }
-keep class io.github.jichuo1.dexmeguviz.ScopedClassAnnotationStringQuery$* { *; }

# Synchronous bounded multi-method query and JNI-created values.
-keep class io.github.jichuo1.dexmeguviz.MethodBatchQuery { *; }
-keep class io.github.jichuo1.dexmeguviz.MethodBatchQuery$* { *; }

# Scoped static input-slot multi-method query.
-keep class io.github.jichuo1.dexmeguviz.ScopedMethodBatchQuery { *; }
-keep class io.github.jichuo1.dexmeguviz.ScopedMethodBatchQuery$* { *; }
