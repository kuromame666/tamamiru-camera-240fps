// Native Darwin primitive proof on a disposable macOS filesystem. This is
// not the iOS controller, AVFoundation/AVKit runtime, or UI test.
import Foundation
import Darwin
func require(_ b:@autoclosure ()->Bool){if !b(){fatalError("NATIVE_GALLERY_PROBE_FAILED")}}
let fm=FileManager.default
let base=fm.temporaryDirectory.appendingPathComponent("native-gallery-"+UUID().uuidString,isDirectory:true)
try fm.createDirectory(at:base,withIntermediateDirectories:false)
defer{try? fm.removeItem(at:base)} // isolated test fixture only
let original=base.appendingPathComponent("original",isDirectory:true)
let pending=base.appendingPathComponent("pending",isDirectory:true)
try fm.createDirectory(at:original,withIntermediateDirectories:false)
try fm.createDirectory(at:pending,withIntermediateDirectories:false)
let key="00000000-0000-0000-0000-000000000001",qname=".delete-"+key
let package=original.appendingPathComponent(key,isDirectory:true)
let collision=pending.appendingPathComponent(qname,isDirectory:true)
try fm.createDirectory(at:package,withIntermediateDirectories:false)
try fm.createDirectory(at:collision,withIntermediateDirectories:false)
let mov=package.appendingPathComponent("capture-"+key+".mov")
let marker=package.appendingPathComponent("recording-state.json")
try Data([1,2,3,4]).write(to:mov);try Data([9,8]).write(to:marker)
let foreign=collision.appendingPathComponent("protected");try Data([7]).write(to:foreign)
let a=original.path.withCString{Darwin.open($0,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)}
let b=pending.path.withCString{Darwin.open($0,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)}
require(a>=0 && b>=0);defer{_ = Darwin.close(a);_ = Darwin.close(b)}
func move(_ source:Int32,_ from:String,_ dest:Int32,_ to:String)->Int32{
    from.withCString{x in to.withCString{y in Darwin.renameatx_np(source,x,dest,y,UInt32(RENAME_EXCL))}}
}
func dirstat(_ fd:Int32,_ name:String)->stat?{
    var s=stat()
    return name.withCString{Darwin.fstatat(fd,$0,&s,AT_SYMLINK_NOFOLLOW)}==0 ? s:nil
}
let old=dirstat(a,key);require(old != nil)
let blocked=move(a,key,b,qname);require(blocked != 0 && errno==EEXIST)
require(fm.fileExists(atPath:mov.path) && fm.fileExists(atPath:foreign.path))
try fm.removeItem(at:collision)
require(move(a,key,b,qname)==0)
let moved=dirstat(b,qname);require(moved?.st_dev==old?.st_dev && moved?.st_ino==old?.st_ino)
let q=qname.withCString{Darwin.openat(b,$0,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)}
require(q>=0);defer{_ = Darwin.close(q)}
let name=mov.lastPathComponent
let file=name.withCString{Darwin.openat(q,$0,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)}
require(file>=0);defer{_ = Darwin.close(file)}
var s=stat();require(Darwin.fstat(file,&s)==0 && (s.st_mode & mode_t(S_IFMT))==mode_t(S_IFREG))
let originalStamp=dirstat(q,name)
require(originalStamp != nil && originalStamp?.st_mtimespec.tv_sec==s.st_mtimespec.tv_sec &&
        originalStamp?.st_mtimespec.tv_nsec==s.st_mtimespec.tv_nsec && originalStamp?.st_ctimespec.tv_nsec==s.st_ctimespec.tv_nsec)
let unknown="foreign-subdir";require(unknown.withCString{Darwin.mkdirat(q,$0,0o700)}==0)
require(name.withCString{Darwin.unlinkat(q,$0,0)}==0)
require(qname.withCString{Darwin.unlinkat(b,$0,AT_REMOVEDIR)} != 0 && errno==ENOTEMPTY)
require(dirstat(q,unknown) != nil && dirstat(q,"recording-state.json") != nil)
// Restore surviving package, not deleted bytes, with exclusive destination.
require(move(b,qname,a,key)==0)
require(dirstat(a,key)?.st_ino==old?.st_ino && fm.fileExists(atPath:marker.path) && !fm.fileExists(atPath:mov.path))
require(fm.fileExists(atPath:package.appendingPathComponent(unknown).path))
print("NATIVE_DARWIN_GALLERY_PRIMITIVES_PASS")
