// paths: the platform's separators and directories, the same program on
// Windows, Linux and macOS: the separator of a path's parts and of PATH's
// entries, the temporary and home directories, and PATH split into its
// directories, with a file name joined onto the first.
//
//   goose run paths.goose

import std;
import os;
import gslib from "../..";
import crypto from "SorinS/goose-crypto@v0.9.9";
import gslib.sys;

fn main() {
    print("path separator  ", [sys::path_sep()]);
    print("list separator  ", [sys::list_sep()]);
    print("temp            ", sys::temp_dir());
    print("home            ", sys::home_dir());
    var path: u8[>..] = [];
    if !env("PATH", path) { print("no PATH"); return; }
    let dirs = sys::split_list(path);
    print("PATH            ", dirs.len, " directories");
    if dirs.len > 0 { print("first, joined   ", dirs[0], [sys::path_sep()], "tool"); }
}
