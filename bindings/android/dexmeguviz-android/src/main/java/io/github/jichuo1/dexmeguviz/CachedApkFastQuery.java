// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

package io.github.jichuo1.dexmeguviz;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.atomic.LongAdder;
import java.util.regex.Pattern;

/**
 * Opt-in persistent cache for {@link NativeApkFastQuery#queryAll}.
 *
 * <p>This class stores the archive wire produced by the native fast scanner in a
 * caller-owned directory. A hit is decoded by {@link NativeApkFastQuery}'s own
 * decoder, so a cached result and a live scan are byte-identical by construction:
 * the cache stores exactly the bytes the native side returned. The cache never
 * changes the behaviour of {@code NativeApkFastQuery} itself; callers must opt in
 * by constructing this object and using its {@code queryAll} overload.</p>
 *
 * <p>Key = cache format version + caller-selected APK identity + input slots,
 * canonical paths, sizes and mtimes + rule bytes and capture flags + every limit
 * that can change acceptance or row content ({@code workers} is excluded because
 * it only reorders native work). The record is a 24-byte header, the key
 * preimage, the wire and a SHA-256 trailer over all preceding bytes. A record
 * whose header, lengths, key preimage or trailer do not match is treated as a
 * miss and, when the cache is writable, deleted and rebuilt. Cache I/O failures
 * never fail a query.</p>
 *
 * <p>Not a trust boundary: the trailer detects corruption, not deliberate
 * replacement. The directory must be app-private. The cache does not authenticate
 * APK signatures or ART-loaded bytes, and it does not turn the partial fast path
 * into a verifier.</p>
 */
public final class CachedApkFastQuery implements AutoCloseable {
    private static final byte[] MAGIC={'D','M','G','J','A','C','1',0};
    private static final int VERSION=1;
    private static final int HEADER_BYTES=24;
    private static final int TRAILER_BYTES=32;
    private static final int MAX_KEY_BYTES=4<<20;
    private static final long MAX_RECORD_BYTES=64L<<20;
    private static final long MAX_TOTAL_BYTES=512L<<20;
    private static final int MAX_RECORDS=16;
    private static final int MAX_PLAN_RULES=16;
    private static final int MAX_RULE_BYTES=65536;
    private static final long MAX_RULES_BYTES=1<<20;
    private static final long STALE_PENDING_MS=3600_000L;
    private static final Pattern RECORD_NAME=Pattern.compile("[0-9a-f]{64}\\.dmgac");
    private static final Pattern PENDING_NAME=Pattern.compile("[0-9a-f]{64}\\.dmgac\\.pending-[0-9a-f-]{36}");

    /** How the APK identity is computed on every lookup. */
    public enum Identity {
        /**
         * Canonical path, file size and mtime. Fastest; a same-size, same-mtime
         * payload rewrite is not detected (the same blind spot as the C++ cache).
         */
        STAT,
        /**
         * STAT plus every {@code classes*.dex} central-directory tuple (enumeration
         * index, name, method, sizes, CRC32) and the total entry count. Detects
         * APK replacement and DEX metadata changes without reading payloads.
         */
        ENTRIES,
        /**
         * STAT plus a SHA-256 over the whole APK file. Detects any byte change,
         * including payload-only rewrites, at the cost of reading the archive on
         * every lookup.
         */
        DIGEST
    }

    /** Hard bounds for the cache directory. No record is published above them. */
    public static final class Limits {
        public final long maxRecordBytes,maxTotalBytes;
        public final int maxRecords;
        public Limits(long maxRecordBytes,long maxTotalBytes,int maxRecords) {
            if(maxRecordBytes<HEADER_BYTES+TRAILER_BYTES||maxRecordBytes>1024L<<20)
                throw new IllegalArgumentException("invalid record byte limit");
            if(maxTotalBytes<maxRecordBytes||maxTotalBytes>4096L<<20)
                throw new IllegalArgumentException("invalid total byte limit");
            if(maxRecords<1||maxRecords>4096)throw new IllegalArgumentException("invalid record count limit");
            this.maxRecordBytes=maxRecordBytes;this.maxTotalBytes=maxTotalBytes;this.maxRecords=maxRecords;
        }
        public static Limits defaults(){return new Limits(MAX_RECORD_BYTES,MAX_TOTAL_BYTES,MAX_RECORDS);}
    }

    /** Immutable configuration. The cache is disabled unless a caller constructs it. */
    public static final class Config {
        public final Identity identity;
        public final Limits limits;
        /** Never create, truncate or delete anything in the directory. Hits are still served. */
        public final boolean readOnly;
        public Config(Identity identity,Limits limits,boolean readOnly) {
            this.identity=Objects.requireNonNull(identity,"identity");
            this.limits=Objects.requireNonNull(limits,"limits");
            this.readOnly=readOnly;
        }
        public static Config defaults(){return new Config(Identity.ENTRIES,Limits.defaults(),false);}
    }

    /** Monotonic counters since construction. Times are summed microseconds. */
    public static final class Statistics {
        public final long hits,misses,rejected,published,writeFailures,evicted,suppressedWrites,bypasses,readFailures;
        /** Time spent fingerprinting APK identities (all lookups, hit or miss). */
        public final long identityMicros;
        /** Time spent reading and verifying record bytes (hit or corrupt probe). */
        public final long readMicros;
        /** Time spent decoding a hit wire once to validate it. */
        public final long decodeMicros;
        private Statistics(long hits,long misses,long rejected,long published,long writeFailures,long evicted,
                           long suppressedWrites,long bypasses,long readFailures,
                           long identityMicros,long readMicros,long decodeMicros) {
            this.hits=hits;this.misses=misses;this.rejected=rejected;this.published=published;
            this.writeFailures=writeFailures;this.evicted=evicted;this.suppressedWrites=suppressedWrites;
            this.bypasses=bypasses;this.readFailures=readFailures;
            this.identityMicros=identityMicros;this.readMicros=readMicros;this.decodeMicros=decodeMicros;
        }
    }

    private final Path directory;
    private final Config config;
    private final LongAdder hits=new LongAdder(),misses=new LongAdder(),rejected=new LongAdder(),
            published=new LongAdder(),writeFailures=new LongAdder(),evicted=new LongAdder(),
            suppressedWrites=new LongAdder(),bypasses=new LongAdder(),readFailures=new LongAdder(),
            identityNanos=new LongAdder(),readNanos=new LongAdder(),decodeNanos=new LongAdder();
    private final Object directoryLock=new Object();
    private volatile boolean closed;

    /**
     * Opens or prepares a cache directory. A writable cache creates the directory;
     * a read-only cache accepts a missing directory as an empty cache.
     */
    public CachedApkFastQuery(File directory,Config config) throws IOException {
        Objects.requireNonNull(directory,"directory");
        this.config=Objects.requireNonNull(config,"config");
        Path path=directory.toPath().toAbsolutePath().normalize();
        if(Files.exists(path,LinkOption.NOFOLLOW_LINKS)) {
            if(!Files.isDirectory(path,LinkOption.NOFOLLOW_LINKS))
                throw new IOException("cache path is not a directory");
        } else if(!config.readOnly) {
            Files.createDirectories(path);
        }
        this.directory=path;
    }

    public CachedApkFastQuery(File directory) throws IOException {
        this(directory,Config.defaults());
    }

    /**
     * Cached variant of {@link NativeApkFastQuery#queryAll}. {@code rules} and
     * {@code captureCalls} must be the exact plan inputs: the first call for a key
     * compiles them, every hit skips compilation and native scanning.
     */
    public NativeApkFastQuery.Result queryAll(List<NativeApkFastQuery.Input> inputs,byte[][] rules,boolean[] captureCalls,
                                              NativeApkFastQuery.Policy policy,FastDexQuery.InputAssumption assumption,
                                              NativeApkFastQuery.SourceLimits sourceLimits,FastDexQuery.Limits queryLimits,
                                              boolean digestMatches,int maxWireBytes) throws IOException {
        String[] slots=NativeApkFastQuery.inputSlots(inputs);
        Resolved resolved=resolve(inputs,slots,rules,captureCalls,policy,assumption,sourceLimits,queryLimits,
                digestMatches,maxWireBytes,false);
        try {
            return NativeApkFastQuery.decodeWire(resolved.wire,slots,sourceLimits,maxWireBytes);
        } catch(RuntimeException damaged) {
            if(!resolved.hit)throw damaged;
            // The record trailer was valid but the payload does not decode: only an
            // incompatible writer can produce this, so reject, rescan live once and
            // republish under the same key.
            rejected.increment();
            byte[] wire=liveScan(inputs,rules,captureCalls,policy,assumption,sourceLimits,queryLimits,
                    digestMatches,maxWireBytes);
            if(resolved.key!=null) {
                discard(resolved.key);
                if(resolved.key.stillCurrent())publish(resolved.key,wire);
            }
            return NativeApkFastQuery.decodeWire(wire,slots,sourceLimits,maxWireBytes);
        }
    }

    /** Package-private raw-wire entry used by the host differential test. */
    byte[] queryWire(List<NativeApkFastQuery.Input> inputs,byte[][] rules,boolean[] captureCalls,
                     NativeApkFastQuery.Policy policy,FastDexQuery.InputAssumption assumption,
                     NativeApkFastQuery.SourceLimits sourceLimits,FastDexQuery.Limits queryLimits,
                     boolean digestMatches,int maxWireBytes) throws IOException {
        return queryWire(inputs,NativeApkFastQuery.inputSlots(inputs),rules,captureCalls,policy,assumption,
                sourceLimits,queryLimits,digestMatches,maxWireBytes);
    }

    private byte[] queryWire(List<NativeApkFastQuery.Input> inputs,String[] slots,byte[][] rules,boolean[] captureCalls,
                             NativeApkFastQuery.Policy policy,FastDexQuery.InputAssumption assumption,
                             NativeApkFastQuery.SourceLimits sourceLimits,FastDexQuery.Limits queryLimits,
                             boolean digestMatches,int maxWireBytes) throws IOException {
        return resolve(inputs,slots,rules,captureCalls,policy,assumption,sourceLimits,queryLimits,
                digestMatches,maxWireBytes,true).wire;
    }

    private static final class Resolved {
        final byte[] wire;
        final boolean hit;
        final Key key;
        Resolved(byte[] wire,boolean hit,Key key){this.wire=wire;this.hit=hit;this.key=key;}
    }

    private Resolved resolve(List<NativeApkFastQuery.Input> inputs,String[] slots,byte[][] rules,boolean[] captureCalls,
                             NativeApkFastQuery.Policy policy,FastDexQuery.InputAssumption assumption,
                             NativeApkFastQuery.SourceLimits sourceLimits,FastDexQuery.Limits queryLimits,
                             boolean digestMatches,int maxWireBytes,boolean validateHit) throws IOException {
        if(closed)throw new IllegalStateException("cache closed");
        validateRequest(inputs,rules,captureCalls,policy,assumption,sourceLimits,queryLimits,maxWireBytes);
        Key key;
        long identityStart=System.nanoTime();
        try {
            key=buildKey(inputs,slots,rules,captureCalls,sourceLimits,queryLimits,digestMatches,maxWireBytes);
        } catch(IOException|RuntimeException|KeyTooLarge keyUnavailable) {
            // A directory that cannot be fingerprinted must not turn a working
            // fast query into a failure; the native scan still validates the APK.
            bypasses.increment();
            return new Resolved(liveScan(inputs,rules,captureCalls,policy,assumption,sourceLimits,queryLimits,
                    digestMatches,maxWireBytes),false,null);
        } finally {
            identityNanos.add(System.nanoTime()-identityStart);
        }
        long readStart=System.nanoTime();
        byte[] cached;
        try {
            cached=readRecord(key,maxWireBytes);
        } finally {
            readNanos.add(System.nanoTime()-readStart);
        }
        if(cached!=null) {
            boolean usable=true;
            if(validateHit) {
                long decodeStart=System.nanoTime();
                try {
                    NativeApkFastQuery.decodeWire(cached,slots,sourceLimits,maxWireBytes);
                } catch(RuntimeException damaged) {
                    // A valid trailer with an undecodable payload can only come from
                    // an incompatible writer; treat it exactly like a corrupt record.
                    rejected.increment();
                    discard(key);
                    usable=false;
                } finally {
                    decodeNanos.add(System.nanoTime()-decodeStart);
                }
            }
            if(usable) {
                hits.increment();
                return new Resolved(cached,true,key);
            }
        }
        misses.increment();
        byte[] wire=liveScan(inputs,rules,captureCalls,policy,assumption,sourceLimits,queryLimits,digestMatches,maxWireBytes);
        // Re-stat before publishing: an APK replaced between fingerprinting and
        // scanning must not be filed under the old key.
        if(key.stillCurrent())publish(key,wire);
        else suppressedWrites.increment();
        return new Resolved(wire,false,key);
    }

    private static byte[] liveScan(List<NativeApkFastQuery.Input> inputs,byte[][] rules,boolean[] captureCalls,
                                   NativeApkFastQuery.Policy policy,FastDexQuery.InputAssumption assumption,
                                   NativeApkFastQuery.SourceLimits sourceLimits,FastDexQuery.Limits queryLimits,
                                   boolean digestMatches,int maxWireBytes) throws IOException {
        try(FastDexQuery.Plans plans=FastDexQuery.compile(rules,captureCalls)) {
            return NativeApkFastQuery.scanWire(inputs,policy,assumption,sourceLimits,queryLimits,plans,
                    digestMatches,maxWireBytes,new String[inputs.size()]);
        }
    }

    private static void validateRequest(List<NativeApkFastQuery.Input> inputs,byte[][] rules,boolean[] captureCalls,
                                        NativeApkFastQuery.Policy policy,FastDexQuery.InputAssumption assumption,
                                        NativeApkFastQuery.SourceLimits sourceLimits,FastDexQuery.Limits queryLimits,
                                        int maxWireBytes) {
        Objects.requireNonNull(inputs,"inputs");Objects.requireNonNull(rules,"rules");
        Objects.requireNonNull(captureCalls,"captureCalls");Objects.requireNonNull(sourceLimits,"sourceLimits");
        Objects.requireNonNull(queryLimits,"queryLimits");
        if(policy!=NativeApkFastQuery.Policy.TRUSTED_IMMUTABLE_APK||
                assumption!=FastDexQuery.InputAssumption.CALLER_ASSERTS_VALID_SORTED_DEX)
            throw new IllegalArgumentException("explicit trusted input assumptions are required");
        if(inputs.isEmpty()||inputs.size()>sourceLimits.maxInputs||maxWireBytes<1||maxWireBytes>64*1024*1024)
            throw new IllegalArgumentException("invalid input count or wire limit");
        if(rules.length<1||rules.length>MAX_PLAN_RULES||captureCalls.length!=rules.length)
            throw new IllegalArgumentException("expected one to sixteen matching queries and flags");
        long total=0;
        for(byte[] rule:rules) {
            Objects.requireNonNull(rule,"query");
            if(rule.length>MAX_RULE_BYTES)throw new IllegalArgumentException("rule bytes exceed limit");
            total+=rule.length;
            if(total>MAX_RULES_BYTES)throw new IllegalArgumentException("rule bytes exceed limit");
        }
    }

    private static final class KeyTooLarge extends Exception {
        private static final long serialVersionUID=1L;
        KeyTooLarge(){super(null,null,false,false);}
    }

    private static final class Key {
        final byte[] digest,preimage;
        private final String[] paths;
        private final long[] sizes,modified;
        Key(byte[] digest,byte[] preimage,String[] paths,long[] sizes,long[] modified) {
            this.digest=digest;this.preimage=preimage;this.paths=paths;this.sizes=sizes;this.modified=modified;
        }
        /** Cheap re-check that no input vanished or was rewritten during the scan. */
        boolean stillCurrent() {
            for(int i=0;i<paths.length;i++) {
                File file=new File(paths[i]);
                if(file.length()!=sizes[i]||file.lastModified()!=modified[i])return false;
            }
            return true;
        }
    }

    private Key buildKey(List<NativeApkFastQuery.Input> inputs,String[] slots,byte[][] rules,boolean[] captureCalls,
                         NativeApkFastQuery.SourceLimits sourceLimits,FastDexQuery.Limits queryLimits,
                         boolean digestMatches,int maxWireBytes) throws IOException,KeyTooLarge {
        ByteArrayOutputStream buffer=new ByteArrayOutputStream(4096);
        DataOutputStream out=new DataOutputStream(buffer);
        out.writeInt(VERSION);
        out.writeInt(config.identity.ordinal());
        out.writeInt(inputs.size());
        String[] paths=new String[inputs.size()];
        long[] sizes=new long[inputs.size()],modified=new long[inputs.size()];
        for(int i=0;i<inputs.size();i++) {
            NativeApkFastQuery.Input input=inputs.get(i);
            File file=input.apk;
            String canonical=file.getCanonicalPath();
            if(!file.isFile())throw new IOException("APK is not a regular file: "+canonical);
            long size=file.length();
            long mtime=file.lastModified();
            if(size<0||mtime<0)throw new IOException("APK metadata unavailable: "+canonical);
            paths[i]=canonical;sizes[i]=size;modified[i]=mtime;
            writeChars(out,slots[i]);
            writeChars(out,canonical);
            out.writeBoolean(input.allowNoDex);
            out.writeLong(size);
            out.writeLong(mtime);
            switch(config.identity) {
                case STAT: break;
                case ENTRIES: writeEntriesIdentity(out,file); break;
                case DIGEST: writeDigestIdentity(out,file,size,mtime); break;
                default: throw new IllegalStateException("unknown identity");
            }
            if(buffer.size()>MAX_KEY_BYTES)throw new KeyTooLarge();
        }
        out.writeInt(rules.length);
        for(int i=0;i<rules.length;i++) {
            out.writeInt(rules[i].length);
            out.write(rules[i]);
            out.writeBoolean(captureCalls[i]);
        }
        // Every source limit that can change acceptance or row content; workers
        // only affects scheduling order, not the returned wire.
        out.writeLong(sourceLimits.maxInputs);
        out.writeLong(sourceLimits.maxSourcesPerInput);
        out.writeLong(sourceLimits.maxSources);
        out.writeLong(sourceLimits.maxEntries);
        out.writeLong(sourceLimits.maxArchivePerInput);
        out.writeLong(sourceLimits.maxArchiveTotal);
        out.writeLong(sourceLimits.maxDexPerInput);
        out.writeLong(sourceLimits.maxDexTotal);
        out.writeLong(sourceLimits.maxOneDex);
        out.writeLong(sourceLimits.maxInflight);
        out.writeLong(sourceLimits.maxZipMetadata);
        out.writeLong(sourceLimits.maxRowsAggregate);
        out.writeLong(queryLimits.maxDexBytes);
        out.writeLong(queryLimits.maxRows);
        out.writeLong(queryLimits.maxCalls);
        out.writeLong(queryLimits.maxTextUnits);
        out.writeLong(queryLimits.maxCodeUnits);
        out.writeLong(queryLimits.maxInstructions);
        out.writeLong(queryLimits.maxWireBytes);
        out.writeBoolean(digestMatches);
        out.writeInt(maxWireBytes);
        out.flush();
        if(buffer.size()>MAX_KEY_BYTES)throw new KeyTooLarge();
        byte[] preimage=buffer.toByteArray();
        return new Key(sha256(preimage),preimage,paths,sizes,modified);
    }

    private static void writeEntriesIdentity(DataOutputStream out,File file) throws IOException {
        // Read the ZIP central directory directly instead of going through
        // java.util.zip.ZipFile: on Android, enumerating a 25k-entry APK through
        // ZipFile costs hundreds of milliseconds. Hashing the raw central-directory
        // bytes covers every entry name, order, method, CRC, both sizes and local
        // offset, and runs in the platform SHA-256 implementation; no payload is
        // read. Structure is not re-validated here: the native scan validates the
        // archive on a miss and a failed scan never publishes a record.
        byte[] central;
        int total;
        long centralOffset,directorySize;
        try(FileChannel channel=FileChannel.open(file.toPath(),StandardOpenOption.READ)) {
            long size=channel.size();
            if(size<22)throw new IOException("APK is too small to hold a ZIP end record");
            int tail=(int)Math.min(size,65557L);
            ByteBuffer end=ByteBuffer.allocate(tail).order(ByteOrder.LITTLE_ENDIAN);
            readFully(channel,size-tail,end);
            int eocd=-1;
            for(int i=tail-22;i>=0;i--) {
                if(end.getInt(i)==0x06054b50) {eocd=i;break;}
            }
            if(eocd<0)throw new IOException("ZIP end record missing");
            total=end.getShort(eocd+10)&0xffff;
            directorySize=end.getInt(eocd+12)&0xffffffffL;
            centralOffset=end.getInt(eocd+16)&0xffffffffL;
            if(total==0xffff||centralOffset==0xffffffffL||directorySize==0xffffffffL)
                throw new IOException("ZIP64 archives are not cached by ENTRIES identity");
            if(total<0||directorySize>MAX_KEY_BYTES||centralOffset<0||centralOffset+directorySize>size)
                throw new IOException("invalid ZIP central directory");
            central=new byte[(int)directorySize];
            ByteBuffer buffer=ByteBuffer.wrap(central).order(ByteOrder.LITTLE_ENDIAN);
            readFully(channel,centralOffset,buffer);
        }
        out.writeInt(total);
        out.writeLong(centralOffset);
        out.writeLong(directorySize);
        out.write(sha256(central));
    }

    private static void readFully(FileChannel channel,long position,ByteBuffer target) throws IOException {
        long at=position;
        while(target.hasRemaining()) {
            int n=channel.read(target,at);
            if(n<0)throw new IOException("unexpected end of file");
            at+=n;
        }
    }

    private static void writeDigestIdentity(DataOutputStream out,File file,long expectedSize,long expectedModified) throws IOException {
        MessageDigest digest=sha256Instance();
        byte[] buffer=new byte[1<<20];
        try(InputStream input=new BufferedInputStream(new FileInputStream(file),1<<20)) {
            int n;
            while((n=input.read(buffer))>0)digest.update(buffer,0,n);
        }
        if(file.length()!=expectedSize||file.lastModified()!=expectedModified)
            throw new IOException("APK changed while computing its cache identity");
        out.write(digest.digest());
    }

    private static void writeChars(DataOutputStream out,String value) throws IOException {
        out.writeInt(value.length());
        for(int i=0;i<value.length();i++)out.writeChar(value.charAt(i));
    }

    private Path recordPath(Key key) {
        return directory.resolve(hex(key.digest)+".dmgac");
    }

    private byte[] readRecord(Key key,int maxWireBytes) {
        Path path=recordPath(key);
        try {
            BasicFileAttributes attributes=Files.readAttributes(path,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
            long size=attributes.size();
            if(!attributes.isRegularFile()||size<HEADER_BYTES+TRAILER_BYTES+1||size>config.limits.maxRecordBytes) {
                reject(path);return null;
            }
            byte[] all=Files.readAllBytes(path);
            if(all.length!=size) { reject(path);return null; }
            ByteBuffer buffer=ByteBuffer.wrap(all).order(ByteOrder.BIG_ENDIAN);
            for(byte expected:MAGIC)if(buffer.get()!=expected) { reject(path);return null; }
            int version=buffer.getInt(),identity=buffer.getInt(),keyLength=buffer.getInt(),wireLength=buffer.getInt();
            if(version!=VERSION||identity!=config.identity.ordinal()||keyLength<1||keyLength>MAX_KEY_BYTES||
                    wireLength<1||wireLength>maxWireBytes) { reject(path);return null; }
            long expected=(long)HEADER_BYTES+keyLength+wireLength+TRAILER_BYTES;
            if(expected!=all.length) { reject(path);return null; }
            byte[] storedKey=new byte[keyLength];
            buffer.get(storedKey);
            if(!MessageDigest.isEqual(storedKey,key.preimage)) { reject(path);return null; }
            byte[] trailer=new byte[TRAILER_BYTES];
            buffer.position(all.length-TRAILER_BYTES);
            buffer.get(trailer);
            if(!MessageDigest.isEqual(sha256(all,0,all.length-TRAILER_BYTES),trailer)) { reject(path);return null; }
            byte[] wire=new byte[wireLength];
            buffer.position(HEADER_BYTES+keyLength);
            buffer.get(wire);
            return wire;
        } catch(NoSuchFileException missing) {
            return null;
        } catch(IOException io) {
            readFailures.increment();
            return null;
        } catch(RuntimeException malformed) {
            reject(path);return null;
        }
    }

    private void reject(Path path) {
        rejected.increment();
        discard(path);
    }

    private void discard(Key key) {
        discard(recordPath(key));
    }

    private void discard(Path path) {
        if(config.readOnly)return;
        synchronized(directoryLock) {
            try {Files.deleteIfExists(path);} catch(IOException ignored) {}
        }
    }

    private void publish(Key key,byte[] wire) {
        if(config.readOnly) {suppressedWrites.increment();return;}
        long recordBytes=(long)HEADER_BYTES+key.preimage.length+wire.length+TRAILER_BYTES;
        if(recordBytes>config.limits.maxRecordBytes||recordBytes>config.limits.maxTotalBytes) {
            writeFailures.increment();return;
        }
        byte[] record;
        try {
            ByteArrayOutputStream buffer=new ByteArrayOutputStream((int)recordBytes);
            buffer.write(MAGIC);
            DataOutputStream out=new DataOutputStream(buffer);
            out.writeInt(VERSION);
            out.writeInt(config.identity.ordinal());
            out.writeInt(key.preimage.length);
            out.writeInt(wire.length);
            out.write(key.preimage);
            out.write(wire);
            out.flush();
            byte[] body=buffer.toByteArray();
            record=new byte[body.length+TRAILER_BYTES];
            System.arraycopy(body,0,record,0,body.length);
            System.arraycopy(sha256(body),0,record,body.length,TRAILER_BYTES);
        } catch(IOException impossible) {
            writeFailures.increment();return;
        }
        Path target=recordPath(key);
        Path temporary=null;
        synchronized(directoryLock) {
            try {
                if(closed){writeFailures.increment();return;}
                Files.createDirectories(directory);
                cleanupPending();
                evict(recordBytes);
                temporary=directory.resolve(hex(key.digest)+".dmgac.pending-"+UUID.randomUUID());
                Files.write(temporary,record,StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE);
                try {
                    Files.move(temporary,target,StandardCopyOption.ATOMIC_MOVE);
                } catch(AtomicMoveNotSupportedException unsupported) {
                    Files.move(temporary,target,StandardCopyOption.REPLACE_EXISTING);
                } catch(IOException moveFailure) {
                    // A concurrent writer may have published the same key first.
                    if(!Files.exists(target,LinkOption.NOFOLLOW_LINKS))throw moveFailure;
                }
                temporary=null;
                published.increment();
            } catch(IOException|RuntimeException failure) {
                // Some Android filesystems reject ATOMIC_MOVE with a runtime
                // exception; a cache write must never fail the query.
                writeFailures.increment();
            } finally {
                if(temporary!=null)try {Files.deleteIfExists(temporary);} catch(IOException ignored) {}
            }
        }
    }

    private void cleanupPending() {
        try(DirectoryStream<Path> stream=Files.newDirectoryStream(directory)) {
            long now=System.currentTimeMillis();
            for(Path path:stream) {
                if(!PENDING_NAME.matcher(path.getFileName().toString()).matches())continue;
                try {
                    if(now-Files.getLastModifiedTime(path).toMillis()>STALE_PENDING_MS)Files.deleteIfExists(path);
                } catch(IOException ignored) {}
            }
        } catch(IOException ignored) {}
    }

    private void evict(long incoming) throws IOException {
        List<Path> records=new ArrayList<>();
        long total=0;
        try(DirectoryStream<Path> stream=Files.newDirectoryStream(directory)) {
            for(Path path:stream) {
                if(!RECORD_NAME.matcher(path.getFileName().toString()).matches())continue;
                BasicFileAttributes attributes;
                try {attributes=Files.readAttributes(path,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);}
                catch(IOException gone) {continue;}
                if(!attributes.isRegularFile())continue;
                records.add(path);total+=attributes.size();
            }
        }
        if(records.size()<config.limits.maxRecords&&total+incoming<=config.limits.maxTotalBytes)return;
        records.sort(Comparator.comparingLong(CachedApkFastQuery::lastModifiedOrZero));
        for(int i=0;i<records.size();i++) {
            if(records.size()<config.limits.maxRecords&&total+incoming<=config.limits.maxTotalBytes)break;
            Path path=records.get(i);
            long size=0;
            try {size=Files.size(path);} catch(IOException ignored) {}
            try {
                if(Files.deleteIfExists(path)) {
                    evicted.increment();
                    records.remove(i--);
                    total-=size;
                }
            } catch(IOException ignored) {}
        }
    }

    private static long lastModifiedOrZero(Path path) {
        try {return Files.getLastModifiedTime(path).toMillis();} catch(IOException ignored) {return 0L;}
    }

    /** Deletes every record and pending file this class owns. Requires a writable cache. */
    public void clear() throws IOException {
        if(config.readOnly)throw new IllegalStateException("read-only cache");
        synchronized(directoryLock) {
            try(DirectoryStream<Path> stream=Files.newDirectoryStream(directory)) {
                for(Path path:stream) {
                    String name=path.getFileName().toString();
                    if(RECORD_NAME.matcher(name).matches()||PENDING_NAME.matcher(name).matches())
                        Files.deleteIfExists(path);
                }
            }
        }
    }

    public Statistics statistics() {
        return new Statistics(hits.sum(),misses.sum(),rejected.sum(),published.sum(),writeFailures.sum(),
                evicted.sum(),suppressedWrites.sum(),bypasses.sum(),readFailures.sum(),
                identityNanos.sum()/1000,readNanos.sum()/1000,decodeNanos.sum()/1000);
    }

    @Override public void close(){closed=true;}

    private static MessageDigest sha256Instance() {
        try {return MessageDigest.getInstance("SHA-256");}
        catch(NoSuchAlgorithmException impossible){throw new IllegalStateException("SHA-256 unavailable",impossible);}
    }

    private static byte[] sha256(byte[] value){return sha256(value,0,value.length);}

    private static byte[] sha256(byte[] value,int offset,int length) {
        MessageDigest digest=sha256Instance();
        digest.update(value,offset,length);
        return digest.digest();
    }

    private static String hex(byte[] value) {
        char[] out=new char[value.length*2];
        for(int i=0;i<value.length;i++) {
            int v=value[i]&255;
            out[i*2]="0123456789abcdef".charAt(v>>>4);
            out[i*2+1]="0123456789abcdef".charAt(v&15);
        }
        return new String(out);
    }
}
