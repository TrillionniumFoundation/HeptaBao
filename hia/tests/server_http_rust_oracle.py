"""Execute exact, unmodified function excerpts from the primary HTTP source.

The five function bodies and their two body-budget constant declarations are
copied byte-for-byte from the primary source. The adapter reduces ParseError
to its message, admits the new bounded byte ABI, and serializes actual outputs.
Zeroizing's owning Vec is represented by Box solely to avoid a dependency on
the complete server Cargo graph. Therefore this oracle verifies the original
byte semantics, not zeroize's Drop implementation or server error transport.
There is no Python port of the decoder, media or body-budget business logic.

The Unicode producer uses this selected compiler's char::is_alphanumeric over
every scalar value. --unicode-profile prints its version and inclusive ranges;
--rewrite-unicode-classifier PATH explicitly regenerates only that HIA helper.
Tests never rewrite the production source. No Python Unicode tables are used.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ORIGINAL = ROOT / "crates/heptabao-server/src/http.rs"
CONSTANT_NAMES = ("MAX_BODY", "MAX_KV2_JSON_WRITE_BODY")
EXCERPTS = (
    (b"fn media_type_is(", b"\n// Both HTTP/1.1"),
    (b"pub(crate) fn json_ingress_body_limit(", b"\nconst MAX_SNAPSHOT_BODY"),
    (b"fn valid_uri_path_escapes(", b"\n#[cfg(test)]\nfn read_request"),
    (b"fn decode_query(", b"\n// Match Go net/http Header.writeSubset"),
    (b"fn decode_native_logical_path(", b"\n#[cfg(test)]\nmod encoded_sdk_path_tests"),
)

PREAMBLE = r'''
#![forbid(unsafe_code)]
use std::io::{self, BufRead, Write};
type Zeroizing<T> = Box<T>;
#[derive(Debug)]
struct ParseError { message: &'static str }
fn bad(message: &'static str) -> ParseError { ParseError { message } }
const LIMIT: usize = 1048576;
const ERROR: u32 = 0x80000000;
'''

ADAPTER = r'''
fn text(input: &[u8]) -> Result<&str,u32> {
    std::str::from_utf8(input).map_err(|_| 257)
}
fn error_code(error: ParseError) -> u32 {
    match error.message {
        "invalid query escape" => 1,
        "invalid query bytes" => 2,
        "invalid query text" => 3,
        "encoded logical path exceeds limit" => 4,
        "invalid encoded logical path" => 5,
        "ambiguous encoded paths are not supported" => 6,
        "invalid UTF-8 logical path" => 7,
        "unsupported encoded logical path character" => 8,
        other => panic!("unmapped original error: {other}"),
    }
}
fn run(operation: &str, args: &[Vec<u8>]) -> (u32,Vec<u8>) {
    if operation == "decode_query" || operation == "decode_logical_path" {
        let reject = |code| (ERROR | code,args[1].clone());
        if args[0].len()>LIMIT || args[1].len()>LIMIT { return reject(256); }
        let input = match text(&args[0]) { Ok(v)=>v,Err(e)=>return reject(e) };
        let result = if operation=="decode_query" { decode_query(input) }
                     else { decode_native_logical_path(input).map(|v| v.into_owned()) };
        let decoded = match result { Ok(v)=>v,Err(e)=>return reject(error_code(e)) };
        if decoded.len()>args[1].len() { return reject(260); }
        let mut output = args[1].clone();
        output[..decoded.len()].copy_from_slice(decoded.as_bytes());
        return (decoded.len() as u32,output);
    }
    if operation=="uri_escapes" {
        if args[0].len()>LIMIT { return (256,Vec::new()); }
        return match text(&args[0]) {
            Ok(v)=>(u32::from(valid_uri_path_escapes(v)),Vec::new()),
            Err(e)=>(e,Vec::new()),
        };
    }
    let body = operation=="json_body_limit";
    let mask = if body { ERROR } else { 0 };
    let count = if body { 3 } else { 2 };
    let media_index = if body { 2 } else { 0 };
    assert_eq!(args[count].len(),4);
    let present = u32::from_le_bytes(args[count][..].try_into().unwrap());
    if present>1 || args[..count].iter().any(|v|v.len()>LIMIT)
       || (present==0 && !args[media_index].is_empty()) { return (mask|256,Vec::new()); }
    let values: Result<Vec<&str>,u32> = args[..count].iter().map(|v|text(v)).collect();
    let values = match values { Ok(v)=>v,Err(e)=>return(mask|e,Vec::new()) };
    let media = if present==1 { Some(values[media_index]) } else { None };
    let result = if body { json_ingress_body_limit(values[0],values[1],media) as u32 }
                 else { assert_eq!(operation,"media_type_is");
                        u32::from(media_type_is(media,values[1])) };
    (result,Vec::new())
}
fn unicode_profile() {
    let version=char::UNICODE_VERSION;
    print!("{{\"version\":[{},{},{}],\"ranges\":[",version.0,version.1,version.2);
    let mut start=None; let mut first=true;
    for point in 128..=0x110000u32 {
        let yes=char::from_u32(point).is_some_and(char::is_alphanumeric);
        if yes && start.is_none() { start=Some(point); }
        if !yes && let Some(low)=start.take() {
            if !first { print!(","); } first=false;
            print!("[{},{}]",low,point-1);
        }
    }
    println!("]}}");
}
fn unicode_bitmap() -> io::Result<()> {
    let mut bytes=vec![0u8;0x110000/8];
    for point in 128..0x110000u32 {
        if char::from_u32(point).is_some_and(char::is_alphanumeric) {
            bytes[point as usize/8] |= 1 << (point%8);
        }
    }
    io::stdout().lock().write_all(&bytes)
}
fn unhex(input: &str) -> Vec<u8> {
    assert_eq!(input.len()%2,0);
    input.as_bytes().chunks_exact(2).map(|pair|
        u8::from_str_radix(std::str::from_utf8(pair).expect("hex ASCII"),16).expect("hex byte")
    ).collect()
}
fn hex(input: &[u8]) -> String {
    use std::fmt::Write;
    let mut output=String::with_capacity(input.len()*2);
    for byte in input { write!(&mut output,"{byte:02x}").expect("String write"); }
    output
}
fn main() -> io::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("--unicode-profile") => {unicode_profile();return Ok(());},
        Some("--unicode-bitmap") => return unicode_bitmap(),
        None => (), _=>panic!("unknown option"),
    }
    let mut output=io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line=line?; let mut parts=line.split('\t');
        let operation=parts.next().expect("operation");
        let args:Vec<Vec<u8>>=parts.map(unhex).collect();
        let (result,bytes)=run(operation,&args);
        writeln!(output,"{result}\t{}",hex(&bytes))?;
    }
    output.flush()
}
'''


def constant_declarations(original):
    """Copy unique one-line usize declarations; unsupported source drift fails."""
    declarations = {}
    for name in CONSTANT_NAMES:
        prefix = f"pub(crate) const {name}: usize = ".encode()
        pattern = rb"(?m)^" + re.escape(prefix) + rb"[^\r\n;]+;$"
        matches = re.findall(pattern, original)
        if len(matches) != 1 or original.count(prefix) != 1:
            raise RuntimeError("Missing, ambiguous, or unsupported original HTTP constant: " + name)
        declarations[name] = matches[0]
    return declarations


class ServerHttpRustOracle:
    def __init__(self, rustc=None):
        selected=rustc or os.environ.get("HEPTABAO_RUSTC") or shutil.which("rustc")
        if selected is None:
            raise RuntimeError("Set HEPTABAO_RUSTC; actual primary HTTP Rust comparison is required")
        self.rustc=Path(selected).resolve()
        self.temporary=tempfile.TemporaryDirectory(prefix="heptabao-server-http-rust-", dir="/tmp")
        work=Path(self.temporary.name)
        try:
            original=ORIGINAL.read_bytes()
            constants=constant_declarations(original)
            excerpts=[]
            for begin,end in EXCERPTS:
                if original.count(begin)!=1:
                    raise RuntimeError("Ambiguous original HTTP function: "+begin.decode())
                start=original.index(begin)
                stop=original.index(end,start)
                excerpts.append(original[start:stop])
            (work/"main.rs").write_bytes(PREAMBLE.encode()+
                                        b"\n\n".join([*constants.values(),*excerpts])+ADAPTER.encode())
            self.executable=work/"oracle"
            result=subprocess.run([str(self.rustc),"--edition=2024","-C","opt-level=2",
                                   str(work/"main.rs"),"-o",str(self.executable)],
                                  capture_output=True,text=True,timeout=60)
            if result.returncode:
                raise RuntimeError("Original HTTP excerpt compilation failed: "+result.stderr)
            version=subprocess.run([str(self.rustc),"--version"],capture_output=True,text=True,
                                   check=True,timeout=10).stdout.strip()
            self.identity={"rustc":version,"source_sha256":sha256(original).hexdigest(),
                           "function_sha256":[sha256(v).hexdigest() for v in excerpts],
                           "constant_sha256":{name:sha256(value).hexdigest()
                                              for name,value in constants.items()},
                           "executable_sha256":sha256(self.executable.read_bytes()).hexdigest(),
                           "original_business_functions_modified":False,
                           "original_zeroize_drop_verified":False,
                           "production_http_transport_included":False}
        except BaseException:
            self.close()
            raise

    def batch(self,cases):
        rows=["\t".join([name.removeprefix("server_http_")]+[
            (arg.to_bytes(4,"little") if isinstance(arg,int) else bytes(arg)).hex()
            for arg in args]) for name,args in cases]
        result=subprocess.run([str(self.executable)],input="\n".join(rows)+"\n",
                              capture_output=True,text=True,timeout=30)
        if result.returncode:
            raise RuntimeError("Original HTTP excerpt execution failed: "+result.stderr)
        lines=result.stdout.splitlines()
        if len(lines)!=len(cases):
            raise RuntimeError("Original HTTP oracle returned an incomplete batch")
        return [(int(code),bytes.fromhex(value)) for code,value in (line.split("\t") for line in lines)]

    def unicode_profile(self):
        result=subprocess.run([str(self.executable),"--unicode-profile"],capture_output=True,
                              check=True,text=True,timeout=10)
        return json.loads(result.stdout)

    def unicode_bitmap(self):
        result=subprocess.run([str(self.executable),"--unicode-bitmap"],capture_output=True,
                              check=True,timeout=10)
        if len(result.stdout)!=0x110000//8:
            raise RuntimeError("Incomplete actual-Rust Unicode bitmap")
        return result.stdout

    def close(self):
        self.temporary.cleanup()

    def __enter__(self):
        return self

    def __exit__(self,*_):
        self.close()


def unicode_classifier(profile):
    """Render a deterministic balanced range tree from actual Rust output."""
    ranges=profile["ranges"]
    previous=126
    for low,high in ranges:
        if not 127<low<=high<0x110000 or low<=previous+1:
            raise ValueError("Rust Unicode ranges must be sorted, maximal, and non-ASCII")
        previous=high
    lines=["fn server_http_unicode_alphanumeric(point:u32) -> (bool) effects() entry(entry)",
           "block entry(point:u32)"]
    counter=0

    def emit(typ,operation,args=(),value=None):
        nonlocal counter
        counter+=1
        name="v_"+str(counter)
        suffix="" if value is None else " "+json.dumps({"value":value},separators=(",",":"))
        lines.append(f"  {name}:{typ} = {operation}({','.join(args)}){suffix}")
        return name

    def tree(items,label,entry=False):
        point="point" if entry else label+"_point"
        if not entry:
            lines.append(f"block {label}({point}:u32)")
        if not items:
            value=emit("bool","const",value=False)
            lines.append(f"  ret({value})")
            return
        middle=len(items)//2
        low,high=items[middle]
        before,rest,upper=(label+suffix for suffix in ("_left","_right","_upper"))
        lower=emit("u32","const",value=low)
        condition=emit("bool","compare.lt",(point,lower))
        lines.append(f"  branch {condition} {before}({point}) {upper}({point})")
        point=upper+"_point"
        lines.append(f"block {upper}({point}:u32)")
        higher=emit("u32","const",value=high)
        condition=emit("bool","compare.le",(point,higher))
        lines.append(f"  branch {condition} yes() {rest}({point})")
        tree(items[:middle],before)
        tree(items[middle+1:],rest)

    tree(ranges,"range",True)
    lines.append("block yes()")
    value=emit("bool","const",value=True)
    lines.extend([f"  ret({value})","end"])
    return "\n".join(lines)+"\n"


if __name__ == "__main__":
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--unicode-profile",action="store_true")
    group.add_argument("--rewrite-unicode-classifier",type=Path)
    options=parser.parse_args()
    with ServerHttpRustOracle() as oracle:
        profile=oracle.unicode_profile()
        if options.unicode_profile:
            print(json.dumps({**profile,"oracle_identity":oracle.identity},sort_keys=True))
        else:
            source=options.rewrite_unicode_classifier.read_text()
            marker="fn server_http_unicode_alphanumeric("
            if source.count(marker)!=1:
                raise RuntimeError("Exactly one HIA Unicode classifier must exist")
            begin=source.index(marker)
            end=source.index("\nend\n",begin)+5
            source=source[:begin]+unicode_classifier(profile)+source[end:]
            options.rewrite_unicode_classifier.write_text(source)
            print(json.dumps({"unicode_version":profile["version"],"ranges":len(profile["ranges"]),
                              "source_sha256":sha256(source.encode()).hexdigest(),
                              "rustc":oracle.identity["rustc"]},sort_keys=True))
