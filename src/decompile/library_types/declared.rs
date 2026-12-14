// Changed in the AlpaGit/zword fork; see "About this fork" in README.md.
//! Documented declarations of system library functions the prototype
//! database has no row for, read by the use-types layer
//! (`PassSet::USE_TYPES`) only: their parameter count fixes a call's
//! arguments (`calls::SignatureEvidence::DocumentedDeclaration`) and their
//! types type the arguments and the result as a database row's would.
//!
//! A row applies only to a call bound to the library that declares it: an
//! import of that library, or (for a Windows DLL's own exports) a function
//! the image's export directory or symbol table names. Every row was
//! written for zword from the source named beside its table, in our own
//! words; nothing is copied from a header file.

use super::known::{FnSig, K, To};

const fn sig(name: &'static str, ret: Option<K>, params: &'static [(&'static str, K)]) -> FnSig {
    FnSig {
        name,
        ret,
        params,
        variadic: false,
    }
}

// --- ntdll.dll --------------------------------------------------------------
//
// System Informer's native API headers (phnt, `ntrtl.h`, MIT licence):
// `NTSTATUS RtlTlsSetValue(ULONG TlsIndex, PVOID TlsData)`,
// `NTSTATUS RtlTlsAlloc(PULONG TlsIndex)`, `NTSTATUS RtlTlsFree(ULONG
// TlsIndex)`, `VOID RtlSetLastWin32Error(LONG Win32Error)`, `VOID
// RtlRestoreLastWin32Error(LONG Win32Error)` and `LONG
// RtlGetLastWin32Error(VOID)`. Kernel32's `SetLastError(DWORD)`, which
// Microsoft documents, forwards to `RtlRestoreLastWin32Error`.

const LONG: K = K::S("LONG", 4);
const ULONG: K = K::U("ULONG", 4);
const NTSTATUS: K = K::S("NTSTATUS", 4);
const PVOID: K = K::P("PVOID", To::Opaque(""));
const PULONG: K = K::P("PULONG", To::Type(&ULONG));

pub static NTDLL: [FnSig; 6] = [
    sig(
        "RtlTlsSetValue",
        Some(NTSTATUS),
        &[("TlsIndex", ULONG), ("TlsData", PVOID)],
    ),
    sig("RtlTlsAlloc", Some(NTSTATUS), &[("TlsIndex", PULONG)]),
    sig("RtlTlsFree", Some(NTSTATUS), &[("TlsIndex", ULONG)]),
    sig("RtlSetLastWin32Error", None, &[("Win32Error", LONG)]),
    sig("RtlRestoreLastWin32Error", None, &[("Win32Error", LONG)]),
    sig("RtlGetLastWin32Error", Some(LONG), &[]),
];

// --- Darwin -----------------------------------------------------------------
//
// Apple Developer Documentation: "CFStringCompare" (Core Foundation,
// `CFComparisonResult CFStringCompare(CFStringRef theString1, CFStringRef
// theString2, CFStringCompareFlags compareOptions)`; `CFComparisonResult`
// is a `CFIndex`, a signed long, and `CFStringCompareFlags` a
// `CFOptionFlags`, an unsigned long) and "os_log_create" (`os_log_t
// os_log_create(const char *subsystem, const char *category)`; `os_log_t`
// is a pointer to the opaque `struct os_log_s`).

const CFSTRING_REF: K = K::P("CFStringRef", To::Opaque("__CFString"));
const CONST_CHAR_P: K = K::P("const char *", To::Type(&K::S("char", 1)));

// Apple Developer Documentation, Core Foundation (the page of each
// function, and "CFBase" for the base types): `CFTypeRef` is a `const void
// *`, `CFIndex` a signed long, `CFTypeID` an unsigned long, `UInt8` an
// unsigned char, and each `...Ref` a pointer to the opaque structure named
// here.
//   `CFTypeRef CFRetain(CFTypeRef cf)`, `void CFRelease(CFTypeRef cf)`,
//   `CFAllocatorRef CFGetAllocator(CFTypeRef cf)`,
//   `CFTypeID CFGetTypeID(CFTypeRef cf)`,
//   `CFDataRef CFDataCreate(CFAllocatorRef allocator, const UInt8 *bytes,
//   CFIndex length)`, `CFIndex CFDataGetLength(CFDataRef theData)`,
//   `const UInt8 *CFDataGetBytePtr(CFDataRef theData)`,
//   `CFMutableDictionaryRef CFDictionaryCreateMutable(CFAllocatorRef
//   allocator, CFIndex capacity, const CFDictionaryKeyCallBacks
//   *keyCallBacks, const CFDictionaryValueCallBacks *valueCallBacks)`,
//   `void CFDictionarySetValue(CFMutableDictionaryRef theDict, const void
//   *key, const void *value)`, `const void *CFDictionaryGetValue(
//   CFDictionaryRef theDict, const void *key)`,
//   `CFIndex CFArrayGetCount(CFArrayRef theArray)` and `const void
//   *CFArrayGetValueAtIndex(CFArrayRef theArray, CFIndex idx)`.
//
// Apple Developer Documentation, IOKit: "IOPMAssertionRelease" (`IOReturn
// IOPMAssertionRelease(IOPMAssertionID AssertionID)`; `IOReturn` is a
// `kern_return_t`, an int, and `IOPMAssertionID` a `uint32_t`),
// "IORegistryEntryCreateCFProperty" (`CFTypeRef
// IORegistryEntryCreateCFProperty(io_registry_entry_t entry, CFStringRef
// key, CFAllocatorRef allocator, IOOptionBits options)`; an
// `io_registry_entry_t` is a Mach port name, an unsigned int, and
// `IOOptionBits` a `UInt32`) and "IOObjectRelease" (`kern_return_t
// IOObjectRelease(io_object_t object)`).

const CFTYPE_REF: K = K::P("CFTypeRef", To::Opaque(""));
const CFINDEX: K = K::S("CFIndex", 8);
const CFALLOCATOR_REF: K = K::P("CFAllocatorRef", To::Opaque("__CFAllocator"));
const CFDATA_REF: K = K::P("CFDataRef", To::Opaque("__CFData"));
const CFARRAY_REF: K = K::P("CFArrayRef", To::Opaque("__CFArray"));
const CFDICTIONARY_REF: K = K::P("CFDictionaryRef", To::Opaque("__CFDictionary"));
const CFMUTABLE_DICTIONARY_REF: K = K::P("CFMutableDictionaryRef", To::Opaque("__CFDictionary"));
const CONST_UINT8_P: K = K::P("const UInt8 *", To::Type(&K::U("UInt8", 1)));
const CONST_VOID_P: K = K::P("const void *", To::Opaque(""));

pub static DARWIN_FRAMEWORKS: [FnSig; 15] = [
    sig("CFRetain", Some(CFTYPE_REF), &[("cf", CFTYPE_REF)]),
    sig("CFRelease", None, &[("cf", CFTYPE_REF)]),
    sig(
        "CFGetAllocator",
        Some(CFALLOCATOR_REF),
        &[("cf", CFTYPE_REF)],
    ),
    sig(
        "CFGetTypeID",
        Some(K::U("CFTypeID", 8)),
        &[("cf", CFTYPE_REF)],
    ),
    sig(
        "CFDataCreate",
        Some(CFDATA_REF),
        &[
            ("allocator", CFALLOCATOR_REF),
            ("bytes", CONST_UINT8_P),
            ("length", CFINDEX),
        ],
    ),
    sig("CFDataGetLength", Some(CFINDEX), &[("theData", CFDATA_REF)]),
    sig(
        "CFDataGetBytePtr",
        Some(CONST_UINT8_P),
        &[("theData", CFDATA_REF)],
    ),
    sig(
        "CFDictionaryCreateMutable",
        Some(CFMUTABLE_DICTIONARY_REF),
        &[
            ("allocator", CFALLOCATOR_REF),
            ("capacity", CFINDEX),
            (
                "keyCallBacks",
                K::P(
                    "const CFDictionaryKeyCallBacks *",
                    To::Opaque("CFDictionaryKeyCallBacks"),
                ),
            ),
            (
                "valueCallBacks",
                K::P(
                    "const CFDictionaryValueCallBacks *",
                    To::Opaque("CFDictionaryValueCallBacks"),
                ),
            ),
        ],
    ),
    sig(
        "CFDictionarySetValue",
        None,
        &[
            ("theDict", CFMUTABLE_DICTIONARY_REF),
            ("key", CONST_VOID_P),
            ("value", CONST_VOID_P),
        ],
    ),
    sig(
        "CFDictionaryGetValue",
        Some(CONST_VOID_P),
        &[("theDict", CFDICTIONARY_REF), ("key", CONST_VOID_P)],
    ),
    sig(
        "CFArrayGetCount",
        Some(CFINDEX),
        &[("theArray", CFARRAY_REF)],
    ),
    sig(
        "CFArrayGetValueAtIndex",
        Some(CONST_VOID_P),
        &[("theArray", CFARRAY_REF), ("idx", CFINDEX)],
    ),
    sig(
        "IOPMAssertionRelease",
        Some(K::S("IOReturn", 4)),
        &[("AssertionID", K::U("IOPMAssertionID", 4))],
    ),
    sig(
        "IORegistryEntryCreateCFProperty",
        Some(CFTYPE_REF),
        &[
            ("entry", K::U("io_registry_entry_t", 4)),
            ("key", CFSTRING_REF),
            ("allocator", CFALLOCATOR_REF),
            ("options", K::U("IOOptionBits", 4)),
        ],
    ),
    sig(
        "IOObjectRelease",
        Some(K::S("kern_return_t", 4)),
        &[("object", K::U("io_object_t", 4))],
    ),
];

pub static DARWIN: [FnSig; 2] = [
    sig(
        "CFStringCompare",
        Some(K::S("CFComparisonResult", 8)),
        &[
            ("theString1", CFSTRING_REF),
            ("theString2", CFSTRING_REF),
            ("compareOptions", K::U("CFStringCompareFlags", 8)),
        ],
    ),
    sig(
        "os_log_create",
        Some(K::P("os_log_t", To::Opaque("os_log_s"))),
        &[("subsystem", CONST_CHAR_P), ("category", CONST_CHAR_P)],
    ),
];

// Itanium C++ ABI exception handling and GCC libstdc++ (cxxabi.h,
// bits/functexcept.h and exception). These free functions have neither
// a receiver nor a hidden return buffer. A mangled suffix alone cannot
// establish that for an arbitrary C++ function.
static ELF_EXCEPTIONS: &[FnSig] = &[
    sig("__cxa_bad_cast", None, &[]),
    sig("__cxa_bad_typeid", None, &[]),
    sig("__cxa_deleted_virtual", None, &[]),
    sig("__cxa_end_catch", None, &[]),
    sig("__cxa_pure_virtual", None, &[]),
    sig("__cxa_rethrow", None, &[]),
    sig("__cxa_throw_bad_array_new_length", None, &[]),
    sig("_ZSt9terminatev", None, &[]),
    sig("_ZSt10unexpectedv", None, &[]),
    sig("_ZSt16__throw_bad_castv", None, &[]),
    sig("_ZSt17__throw_bad_allocv", None, &[]),
    sig("_ZSt18__throw_bad_typeidv", None, &[]),
    sig("_ZSt21__throw_bad_exceptionv", None, &[]),
    sig("_ZSt25__throw_bad_function_callv", None, &[]),
    sig("_ZSt28__throw_bad_array_new_lengthv", None, &[]),
];

// Global unsized deallocation and the single-message overloads of
// libstdc++ exception helpers (new and bits/functexcept.h). A sized or
// aligned delete, or a variadic format helper, has a different symbol.
static ELF_POINTERS: &[FnSig] = &[
    sig("_ZdaPv", None, &[("ptr", K::P("void *", To::Opaque("")))]),
    sig("_ZdlPv", None, &[("ptr", K::P("void *", To::Opaque("")))]),
    sig("_ZSt19__throw_ios_failurePKc", None, MESSAGE),
    sig("_ZSt19__throw_logic_errorPKc", None, MESSAGE),
    sig("_ZSt19__throw_range_errorPKc", None, MESSAGE),
    sig("_ZSt20__throw_domain_errorPKc", None, MESSAGE),
    sig("_ZSt20__throw_length_errorPKc", None, MESSAGE),
    sig("_ZSt20__throw_out_of_rangePKc", None, MESSAGE),
    sig("_ZSt21__throw_runtime_errorPKc", None, MESSAGE),
    sig("_ZSt22__throw_overflow_errorPKc", None, MESSAGE),
    sig("_ZSt23__throw_underflow_errorPKc", None, MESSAGE),
    sig("_ZSt24__throw_invalid_argumentPKc", None, MESSAGE),
];
const MESSAGE: &[(&str, K)] = &[("message", CONST_CHAR_P)];

// Itanium C++ ABI Level I unwinding interface (`unwind.h`, Linux Standard Base
// and libgcc): exact non-variadic integer/pointer signatures for verified ELF
// import stubs and GOT slots.
const UNWIND_PTR: K = K::P("void *", To::Opaque(""));
const UNWIND_INT: K = K::S("int", 4);
const UNWIND_ULONG: K = K::U("uint64_t", 8);
const UNWIND_INT_PTR: K = K::P("int *", To::Type(&UNWIND_INT));
static ELF_UNWIND: &[FnSig] = &[
    sig(
        "_Unwind_Backtrace",
        Some(UNWIND_INT),
        &[("trace", UNWIND_PTR), ("trace_argument", UNWIND_PTR)],
    ),
    sig("_Unwind_Resume", None, &[("object", UNWIND_PTR)]),
    sig(
        "_Unwind_RaiseException",
        Some(UNWIND_INT),
        &[("object", UNWIND_PTR)],
    ),
    sig("_Unwind_DeleteException", None, &[("object", UNWIND_PTR)]),
    sig(
        "_Unwind_Resume_or_Rethrow",
        Some(UNWIND_INT),
        &[("object", UNWIND_PTR)],
    ),
    sig(
        "_Unwind_GetIP",
        Some(UNWIND_ULONG),
        &[("context", UNWIND_PTR)],
    ),
    sig(
        "_Unwind_SetIP",
        None,
        &[("context", UNWIND_PTR), ("val", UNWIND_ULONG)],
    ),
    sig(
        "_Unwind_GetCFA",
        Some(UNWIND_ULONG),
        &[("context", UNWIND_PTR)],
    ),
    sig(
        "_Unwind_GetGR",
        Some(UNWIND_ULONG),
        &[("context", UNWIND_PTR), ("index", UNWIND_INT)],
    ),
    sig(
        "_Unwind_SetGR",
        None,
        &[
            ("context", UNWIND_PTR),
            ("index", UNWIND_INT),
            ("val", UNWIND_ULONG),
        ],
    ),
    sig(
        "_Unwind_GetLanguageSpecificData",
        Some(UNWIND_PTR),
        &[("context", UNWIND_PTR)],
    ),
    sig(
        "_Unwind_GetRegionStart",
        Some(UNWIND_ULONG),
        &[("context", UNWIND_PTR)],
    ),
    sig(
        "_Unwind_GetIPInfo",
        Some(UNWIND_ULONG),
        &[("context", UNWIND_PTR), ("ip_before_insn", UNWIND_INT_PTR)],
    ),
    sig(
        "_Unwind_FindEnclosingFunction",
        Some(UNWIND_PTR),
        &[("pc", UNWIND_PTR)],
    ),
];

// Itanium C++ ABI standard global allocation and sized/aligned deallocation
// operators (ISO C++14/17 `<new>`): exact non-variadic integer/pointer
// signatures for verified ELF import stubs and GOT slots under generation 2.
const ALLOC_PTR: K = K::P("void *", To::Opaque(""));
const ALLOC_SIZE: K = K::U("size_t", 8);
static ELF_ALLOCATORS: &[FnSig] = &[
    sig("_Znwm", Some(ALLOC_PTR), &[("size", ALLOC_SIZE)]),
    sig("_Znam", Some(ALLOC_PTR), &[("size", ALLOC_SIZE)]),
    sig(
        "_ZnwmSt11align_val_t",
        Some(ALLOC_PTR),
        &[("size", ALLOC_SIZE), ("alignment", ALLOC_SIZE)],
    ),
    sig(
        "_ZnamSt11align_val_t",
        Some(ALLOC_PTR),
        &[("size", ALLOC_SIZE), ("alignment", ALLOC_SIZE)],
    ),
    sig("_ZdlPvm", None, &[("ptr", ALLOC_PTR), ("size", ALLOC_SIZE)]),
    sig("_ZdaPvm", None, &[("ptr", ALLOC_PTR), ("size", ALLOC_SIZE)]),
    sig(
        "_ZdlPvSt11align_val_t",
        None,
        &[("ptr", ALLOC_PTR), ("alignment", ALLOC_SIZE)],
    ),
    sig(
        "_ZdaPvSt11align_val_t",
        None,
        &[("ptr", ALLOC_PTR), ("alignment", ALLOC_SIZE)],
    ),
    sig(
        "_ZdlPvmSt11align_val_t",
        None,
        &[
            ("ptr", ALLOC_PTR),
            ("size", ALLOC_SIZE),
            ("alignment", ALLOC_SIZE),
        ],
    ),
    sig(
        "_ZdaPvmSt11align_val_t",
        None,
        &[
            ("ptr", ALLOC_PTR),
            ("size", ALLOC_SIZE),
            ("alignment", ALLOC_SIZE),
        ],
    ),
];

// Standard POSIX, LSB and glibc ELF C functions absent from the built-in
// prototype database: exact non-variadic integer/pointer signatures under
// generation 6.
const STD_CHAR_PTR: K = K::P("char *", To::Opaque(""));
const STD_CONST_CHAR_PTR: K = K::P("const char *", To::Opaque(""));
const STD_INT: K = K::S("int", 4);
const STD_LONG: K = K::S("long", 8);
static ELF_STANDARD_C: &[FnSig] = &[
    sig(
        "backtrace",
        Some(STD_INT),
        &[("buffer", ALLOC_PTR), ("size", STD_INT)],
    ),
    sig(
        "backtrace_symbols_fd",
        None,
        &[("buffer", ALLOC_PTR), ("size", STD_INT), ("fd", STD_INT)],
    ),
    sig(
        "__xpg_strerror_r",
        Some(STD_INT),
        &[
            ("errnum", STD_INT),
            ("buf", STD_CHAR_PTR),
            ("buflen", ALLOC_SIZE),
        ],
    ),
    sig("ftello64", Some(STD_LONG), &[("stream", ALLOC_PTR)]),
    sig(
        "glob64",
        Some(STD_INT),
        &[
            ("pattern", STD_CONST_CHAR_PTR),
            ("flags", STD_INT),
            ("errfunc", ALLOC_PTR),
            ("pglob", ALLOC_PTR),
        ],
    ),
    sig("globfree64", None, &[("pglob", ALLOC_PTR)]),
    sig(
        "mkostemp64",
        Some(STD_INT),
        &[("template", STD_CHAR_PTR), ("flags", STD_INT)],
    ),
    sig(
        "statfs64",
        Some(STD_INT),
        &[("path", STD_CONST_CHAR_PTR), ("buf", ALLOC_PTR)],
    ),
    sig(
        "__xstat64",
        Some(STD_INT),
        &[
            ("ver", STD_INT),
            ("path", STD_CONST_CHAR_PTR),
            ("stat_buf", ALLOC_PTR),
        ],
    ),
    sig(
        "__fxstat64",
        Some(STD_INT),
        &[
            ("ver", STD_INT),
            ("fildes", STD_INT),
            ("stat_buf", ALLOC_PTR),
        ],
    ),
    sig(
        "__lxstat64",
        Some(STD_INT),
        &[
            ("ver", STD_INT),
            ("path", STD_CONST_CHAR_PTR),
            ("stat_buf", ALLOC_PTR),
        ],
    ),
    sig("__tls_get_addr", Some(ALLOC_PTR), &[("ti", ALLOC_PTR)]),
    // Itanium C++ ABI runtime functions (`cxxabi.h`, fixed C linkage) and
    // ISO C++ `<new>` nothrow allocation/deallocation operators.
    sig(
        "__cxa_begin_catch",
        Some(ALLOC_PTR),
        &[("exception", ALLOC_PTR)],
    ),
    sig(
        "__cxa_allocate_exception",
        Some(ALLOC_PTR),
        &[("thrown_size", ALLOC_SIZE)],
    ),
    sig(
        "__cxa_free_exception",
        None,
        &[("thrown_exception", ALLOC_PTR)],
    ),
    sig(
        "__cxa_throw",
        None,
        &[
            ("thrown_exception", ALLOC_PTR),
            ("tinfo", ALLOC_PTR),
            ("dest", ALLOC_PTR),
        ],
    ),
    sig(
        "__cxa_guard_acquire",
        Some(STD_INT),
        &[("guard", ALLOC_PTR)],
    ),
    sig("__cxa_guard_release", None, &[("guard", ALLOC_PTR)]),
    sig("__cxa_guard_abort", None, &[("guard", ALLOC_PTR)]),
    sig(
        "_ZnwmRKSt9nothrow_t",
        Some(ALLOC_PTR),
        &[("size", ALLOC_SIZE), ("nothrow", ALLOC_PTR)],
    ),
    sig(
        "_ZnamRKSt9nothrow_t",
        Some(ALLOC_PTR),
        &[("size", ALLOC_SIZE), ("nothrow", ALLOC_PTR)],
    ),
    sig(
        "_ZdlPvRKSt9nothrow_t",
        None,
        &[("ptr", ALLOC_PTR), ("nothrow", ALLOC_PTR)],
    ),
    sig(
        "_ZdaPvRKSt9nothrow_t",
        None,
        &[("ptr", ALLOC_PTR), ("nothrow", ALLOC_PTR)],
    ),
];

pub(crate) fn elf_standard_c(name: &str) -> Option<&'static FnSig> {
    ELF_STANDARD_C.iter().find(|row| row.name == name)
}

pub(crate) fn elf_allocator(name: &str) -> Option<&'static FnSig> {
    if !name.starts_with("_Z") {
        return None;
    }
    ELF_ALLOCATORS.iter().find(|row| row.name == name)
}

pub(crate) fn elf_unwind(name: &str) -> Option<&'static FnSig> {
    if !name.starts_with("_Unwind_") {
        return None;
    }
    ELF_UNWIND.iter().find(|row| row.name == name)
}

pub(crate) fn elf_pointer(name: &str) -> Option<&'static FnSig> {
    if !name.starts_with("_Z") {
        return None;
    }
    ELF_POINTERS.iter().find(|row| row.name == name)
}

/// The row declaring `name` for an image of `format` on a 64-bit target.
pub fn row(format: &str, name: &str) -> Option<&'static FnSig> {
    let table: &'static [FnSig] = match format {
        "pe" => &NTDLL,
        "elf" if name.starts_with("__cxa_") || name.starts_with("_ZSt") => ELF_EXCEPTIONS,
        "macho" => {
            return DARWIN
                .iter()
                .chain(DARWIN_FRAMEWORKS.iter())
                .find(|row| row.name == name);
        }
        _ => return None,
    };
    table.iter().find(|row| row.name == name)
}

/// Whether `library`, the import's library as the image names it, is the
/// library that declares the rows of `format`.
pub fn declaring_library(format: &str, library: &str) -> bool {
    match format {
        "pe" => library.eq_ignore_ascii_case("ntdll.dll") || library.eq_ignore_ascii_case("ntdll"),
        "macho" => matches!(
            library,
            "/usr/lib/libSystem.B.dylib"
                | "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
                | "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
        ),
        _ => false,
    }
}

/// The row of `name` in any table: the tables declare no name twice.
pub fn by_name(name: &str) -> Option<&'static FnSig> {
    all().find(|row| row.name == name)
}

/// Every row, for the replay type shim.
pub fn all() -> impl Iterator<Item = &'static FnSig> {
    NTDLL
        .iter()
        .chain(DARWIN.iter())
        .chain(DARWIN_FRAMEWORKS.iter())
        .chain(ELF_EXCEPTIONS)
        .chain(ELF_POINTERS)
        .chain(ELF_UNWIND)
        .chain(ELF_ALLOCATORS)
        .chain(ELF_STANDARD_C)
}
