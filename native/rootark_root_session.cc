// Issue #66: Hardened Native RootSession N-API addon (Windows NTFS NtCreateFile+CFAPI / Linux openat2+renameat2).
// Enforces opaque handle custody via napi_type_tag; JS objects/paths cannot forge authority.

#include <node_api.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <winternl.h>
#include <cfapi.h>
#include <sddl.h>
#include <aclapi.h>
#pragma comment(lib, "cldapi.lib")
#pragma comment(lib, "advapi32.lib")
#else
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace {

// Private N-API type tag preventing any JS object from impersonating a native session.
const napi_type_tag kRootSessionTag = {
  0x6f727461726b5f36ULL,
  0x365f726f6f745f31ULL,
};

struct NativeSession;

struct OpenedFile {
  NativeSession* session = nullptr;
  napi_ref session_ref = nullptr;
  uint64_t size = 0;
  bool can_sync = true;
  bool closed = false;
#ifdef _WIN32
  HANDLE handle = INVALID_HANDLE_VALUE;
  void close() {
    if (closed) return;
    closed = true;
    if (handle != INVALID_HANDLE_VALUE) {
      CloseHandle(handle);
      handle = INVALID_HANDLE_VALUE;
    }
  }
#else
  int fd = -1;
  void close() {
    if (closed) return;
    closed = true;
    if (fd >= 0) {
      ::close(fd);
      fd = -1;
    }
  }
#endif
};

napi_value throw_err(napi_env env, const char* code, const char* msg) {
  napi_throw_error(env, code, msg);
  return nullptr;
}

bool get_utf8(napi_env env, napi_value val, std::string& out) {
  napi_valuetype t;
  if (napi_typeof(env, val, &t) != napi_ok || t != napi_string) return false;
  size_t len = 0;
  if (napi_get_value_string_utf8(env, val, nullptr, 0, &len) != napi_ok) return false;
  if (len > 4096) return false;
  out.resize(len);
  if (len > 0 && napi_get_value_string_utf8(env, val, &out[0], len + 1, &len) != napi_ok) return false;
  return true;
}

#ifdef _WIN32
bool is_win_reserved_name(const std::string& seg) {
  if (seg.empty()) return true;
  if (seg.back() == '.' || seg.back() == ' ') return true;
  size_t dot = seg.find('.');
  std::string base = (dot == std::string::npos) ? seg : seg.substr(0, dot);
  for (char& c : base) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  if (base == "CON" || base == "PRN" || base == "AUX" || base == "NUL") return true;
  if (base.size() == 4 && (base.rfind("COM", 0) == 0 || base.rfind("LPT", 0) == 0)
      && base[3] >= '1' && base[3] <= '9') return true;
  return false;
}
#endif

bool split_safe_rel(const std::string& rel, std::vector<std::string>& parts) {
  parts.clear();
  if (rel.empty() || rel.size() > 2048) return false;
  if (rel.front() == '/' || rel.back() == '/') return false;
  if (rel.find('\\') != std::string::npos || rel.find('\0') != std::string::npos) return false;
#ifdef _WIN32
  if (rel.find(':') != std::string::npos) return false;
#endif
  size_t start = 0;
  while (start < rel.size()) {
    size_t slash = rel.find('/', start);
    std::string seg = (slash == std::string::npos) ? rel.substr(start) : rel.substr(start, slash - start);
    if (seg.empty() || seg == "." || seg == "..") return false;
#ifdef _WIN32
    if (is_win_reserved_name(seg)) return false;
#endif
    parts.push_back(seg);
    if (slash == std::string::npos) break;
    start = slash + 1;
  }
  return !parts.empty();
}

#ifdef _WIN32

using NtCreateFileFn = NTSTATUS (NTAPI*)(
  PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
  PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

NtCreateFileFn get_nt_create_file() {
  static NtCreateFileFn fn = reinterpret_cast<NtCreateFileFn>(
    GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
  return fn;
}

std::wstring utf8_to_wide(const std::string& s) {
  if (s.empty()) return L"";
  int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
  if (n <= 0) return L"";
  std::wstring w(static_cast<size_t>(n), L'\0');
  MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), &w[0], n);
  return w;
}

std::string wide_to_utf8(const std::wstring& w) {
  if (w.empty()) return "";
  int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
  if (n <= 0) return "";
  std::string s(static_cast<size_t>(n), '\0');
  WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w.data(), static_cast<int>(w.size()), &s[0], n, nullptr, nullptr);
  return s;
}

std::wstring to_extended_path(const std::wstring& p) {
  if (p.rfind(L"\\\\?\\", 0) == 0) return p;
  if (p.size() >= 3 && p[1] == L':' && p[2] == L'\\') return L"\\\\?\\" + p;
  return p;
}

bool verify_dir_handle(HANDLE h, FILE_ID_INFO& out_id) {
  if (h == INVALID_HANDLE_VALUE || h == nullptr) return false;
  FILE_ATTRIBUTE_TAG_INFO attr{};
  if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &attr, sizeof(attr))) return false;
  if (!(attr.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return false;
  if (attr.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
    if ((attr.ReparseTag & 0xFFFF0FFFUL) != IO_REPARSE_TAG_CLOUD) return false;
  }
  if (!GetFileInformationByHandleEx(h, FileIdInfo, &out_id, sizeof(out_id))) return false;
  wchar_t fsname[64]{};
  if (!GetVolumeInformationByHandleW(h, nullptr, 0, nullptr, nullptr, nullptr, fsname, 64)) return false;
  return _wcsicmp(fsname, L"NTFS") == 0;
}

bool verify_root_owner_dacl(HANDLE h) {
  HANDLE tok = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
  DWORD needed = 0;
  GetTokenInformation(tok, TokenUser, nullptr, 0, &needed);
  std::vector<unsigned char> tbuf(needed);
  bool tok_ok = needed > 0 && GetTokenInformation(tok, TokenUser, tbuf.data(), needed, &needed);
  CloseHandle(tok);
  if (!tok_ok) return false;
  PSID cur_sid = reinterpret_cast<TOKEN_USER*>(tbuf.data())->User.Sid;

  PSECURITY_DESCRIPTOR sd = nullptr;
  PSID owner = nullptr;
  PACL dacl = nullptr;
  if (GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
      &owner, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS) return false;
  bool ok = dacl != nullptr && owner && (EqualSid(owner, cur_sid) || IsWellKnownSid(owner, WinBuiltinAdministratorsSid));
  if (ok && dacl) {
    ACL_SIZE_INFORMATION asi{};
    if (!GetAclInformation(dacl, &asi, sizeof(asi), AclSizeInformation)) ok = false;
    for (DWORD i = 0; ok && i < asi.AceCount; ++i) {
      LPVOID ace = nullptr;
      if (!GetAce(dacl, i, &ace)) { ok = false; break; }
      auto* hdr = static_cast<PACE_HEADER>(ace);
      // Inherit-only ACEs (e.g. CREATOR OWNER) do not apply to the root itself.
      if (hdr->AceFlags & INHERIT_ONLY_ACE) continue;
      if (hdr->AceType == ACCESS_DENIED_ACE_TYPE) continue;
      // Callback, object and any other unfamiliar ACE type cannot be
      // evaluated here: fail closed instead of silently accepting it.
      if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE) { ok = false; break; }
      {
        auto* aa = static_cast<PACCESS_ALLOWED_ACE>(ace);
        PSID s = &aa->SidStart;
        bool write_mask = (aa->Mask & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES
          | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL)) != 0;
        if (write_mask && !EqualSid(s, cur_sid) && !IsWellKnownSid(s, WinLocalSystemSid)
            && !IsWellKnownSid(s, WinBuiltinAdministratorsSid)) {
          ok = false;
        }
      }
    }
  }
  LocalFree(sd);
  return ok;
}

bool same_file_id(const FILE_ID_INFO& a, const FILE_ID_INFO& b) {
  return a.VolumeSerialNumber == b.VolumeSerialNumber &&
         std::memcmp(&a.FileId, &b.FileId, sizeof(a.FileId)) == 0;
}

bool verify_same_path_id(const std::wstring& p, const FILE_ID_INFO& expected) {
  HANDLE h = CreateFileW(p.c_str(), FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (h == INVALID_HANDLE_VALUE) return false;
  FILE_ID_INFO cur{};
  bool ok = GetFileInformationByHandleEx(h, FileIdInfo, &cur, sizeof(cur)) && same_file_id(cur, expected);
  CloseHandle(h);
  return ok;
}

// Open strictly relative to a held directory HANDLE via NtCreateFile (no intermediate pathname TOCTOU).
HANDLE open_step_relative(HANDLE dir_h, const std::wstring& seg, ACCESS_MASK access,
    DWORD share, ULONG disp, ULONG create_opts, NTSTATUS* out_status = nullptr) {
  auto nt_create = get_nt_create_file();
  if (!nt_create || dir_h == INVALID_HANDLE_VALUE || seg.empty() || seg.size() > 255) return INVALID_HANDLE_VALUE;
  UNICODE_STRING ustr{};
  ustr.Length = static_cast<USHORT>(seg.size() * sizeof(wchar_t));
  ustr.MaximumLength = ustr.Length;
  ustr.Buffer = const_cast<PWSTR>(seg.data());
  OBJECT_ATTRIBUTES oa{};
  oa.Length = sizeof(oa);
  oa.RootDirectory = dir_h;
  oa.ObjectName = &ustr;
  oa.Attributes = OBJ_CASE_INSENSITIVE;
  IO_STATUS_BLOCK iosb{};
  HANDLE out = INVALID_HANDLE_VALUE;
  NTSTATUS st = nt_create(&out, access, &oa, &iosb, nullptr, FILE_ATTRIBUTE_NORMAL,
    share, disp, create_opts | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT, nullptr, 0);
  if (out_status) *out_status = st;
  if (!NT_SUCCESS(st)) return INVALID_HANDLE_VALUE;
  return out;
}

struct AncestorHandle {
  HANDLE h = INVALID_HANDLE_VALUE;
  std::wstring path;
  FILE_ID_INFO id{};
  ~AncestorHandle() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
};

struct NativeSession {
  std::wstring root_path;
  std::wstring root_ext_path;
  HANDLE root_handle = INVALID_HANDLE_VALUE;
  FILE_ID_INFO root_id{};
  std::vector<std::unique_ptr<AncestorHandle>> ancestors;
  std::vector<OpenedFile*> opened_files;
  CF_CONNECTION_KEY cf_conn{};
  bool cf_connected = false;
  std::wstring cf_root;
  bool closed = false;

  ~NativeSession() { close_all(); }

  void close_all() {
    if (closed) return;
    closed = true;
    for (OpenedFile* file : opened_files) {
      file->close();
      // Environment-shutdown finalizers can run independently.
      file->session = nullptr;
    }
    opened_files.clear();
    if (cf_connected) {
      CfDisconnectSyncRoot(cf_conn);
      CfUnregisterSyncRoot(cf_root.c_str());
      cf_connected = false;
    }
    if (root_handle != INVALID_HANDLE_VALUE) {
      CloseHandle(root_handle);
      root_handle = INVALID_HANDLE_VALUE;
    }
    ancestors.clear();
  }

  bool verify_custody() const {
    if (closed || root_handle == INVALID_HANDLE_VALUE) return false;
    if (!verify_same_path_id(root_ext_path, root_id)) return false;
    for (const auto& a : ancestors) {
      if (!verify_same_path_id(a->path, a->id)) return false;
    }
    return true;
  }

  bool open_root(const std::string& utf8_root) {
    if (!get_nt_create_file()) return false;
    std::wstring w = utf8_to_wide(utf8_root);
    if (w.size() < 4 || w[1] != L':' || w[2] != L'\\') return false;
    wchar_t full[4096]{};
    DWORD flen = GetFullPathNameW(w.c_str(), 4096, full, nullptr);
    if (!flen || flen >= 4096) return false;
    root_path = full;
    while (root_path.size() > 3 && root_path.back() == L'\\') root_path.pop_back();
    root_ext_path = to_extended_path(root_path);

    std::wstring prefix = root_path.substr(0, 3);
    auto push_ancestor = [&](const std::wstring& seg) -> bool {
      auto a = std::make_unique<AncestorHandle>();
      a->path = to_extended_path(seg);
      a->h = CreateFileW(a->path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
      if (a->h == INVALID_HANDLE_VALUE) return false;
      if (!verify_dir_handle(a->h, a->id)) return false;
      ancestors.push_back(std::move(a));
      return true;
    };
    if (!push_ancestor(prefix)) return false;
    size_t pos = 3;
    while (pos < root_path.size()) {
      size_t next = root_path.find(L'\\', pos);
      if (next == std::wstring::npos) break;
      if (!push_ancestor(root_path.substr(0, next))) return false;
      pos = next + 1;
    }

    root_handle = CreateFileW(root_ext_path.c_str(),
      FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY | READ_CONTROL | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | SYNCHRONIZE,
      FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    return verify_dir_handle(root_handle, root_id) && verify_root_owner_dacl(root_handle);
  }

  HANDLE open_dir_chain(const std::vector<std::string>& dir_parts, bool ensure_parents) {
    if (!verify_custody()) return INVALID_HANDLE_VALUE;
    HANDLE cur = INVALID_HANDLE_VALUE;
    if (!DuplicateHandle(GetCurrentProcess(), root_handle, GetCurrentProcess(), &cur, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
      return INVALID_HANDLE_VALUE;
    }
    for (const auto& seg_utf8 : dir_parts) {
      std::wstring seg = utf8_to_wide(seg_utf8);
      if (seg.empty()) { CloseHandle(cur); return INVALID_HANDLE_VALUE; }
      ULONG disp = ensure_parents ? FILE_OPEN_IF : FILE_OPEN;
      HANDLE next = open_step_relative(cur, seg,
        FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, disp, FILE_DIRECTORY_FILE);
      CloseHandle(cur);
      if (next == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
      FILE_ID_INFO did{};
      if (!verify_dir_handle(next, did)) { CloseHandle(next); return INVALID_HANDLE_VALUE; }
      cur = next;
    }
    return cur;
  }
};

#else // POSIX (Linux)

struct AncestorFd {
  int fd = -1;
  dev_t dev = 0;
  ino_t ino = 0;
  ~AncestorFd() { if (fd >= 0) close(fd); }
};

int sys_openat2(int dirfd, const char* pathname, uint64_t flags, uint64_t mode, uint64_t resolve) {
  struct open_how how{};
  how.flags = flags | O_CLOEXEC | O_NOFOLLOW;
  how.mode = mode;
  how.resolve = resolve;
  return static_cast<int>(syscall(SYS_openat2, dirfd, pathname, &how, sizeof(how)));
}

struct NativeSession {
  std::string root_path;
  int root_fd = -1;
  dev_t root_dev = 0;
  ino_t root_ino = 0;
  std::vector<std::unique_ptr<AncestorFd>> ancestors;
  std::vector<OpenedFile*> opened_files;
  bool closed = false;

  ~NativeSession() { close_all(); }

  void close_all() {
    if (closed) return;
    closed = true;
    for (OpenedFile* file : opened_files) {
      file->close();
      // Environment-shutdown finalizers can run independently.
      file->session = nullptr;
    }
    opened_files.clear();
    if (root_fd >= 0) { close(root_fd); root_fd = -1; }
    ancestors.clear();
  }

  bool verify_custody() const {
    if (closed || root_fd < 0) return false;
    struct stat st{};
    if (fstat(root_fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_nlink == 0) return false;
    if (st.st_dev != root_dev || st.st_ino != root_ino) return false;
    // Admission required a private root owned by this UID; a later chmod or
    // chown must revoke custody, not only an inode swap.
    if (st.st_uid != geteuid() || (st.st_mode & 0022) != 0) return false;
    for (const auto& a : ancestors) {
      struct stat ast{};
      if (fstat(a->fd, &ast) != 0 || !S_ISDIR(ast.st_mode) || ast.st_nlink == 0) return false;
      if (ast.st_dev != a->dev || ast.st_ino != a->ino) return false;
      if ((ast.st_mode & 0022) != 0 && !(ast.st_mode & S_ISVTX)) return false;
    }
    int cur_fd = sys_openat2(AT_FDCWD, root_path.c_str(), O_RDONLY | O_DIRECTORY, 0, RESOLVE_NO_SYMLINKS);
    if (cur_fd < 0) return false;
    struct stat cur_st{};
    bool same = fstat(cur_fd, &cur_st) == 0 && S_ISDIR(cur_st.st_mode) && cur_st.st_nlink > 0
      && cur_st.st_dev == root_dev && cur_st.st_ino == root_ino;
    close(cur_fd);
    return same;
  }

  bool open_root(const std::string& path) {
    if (path.empty() || path[0] != '/') return false;
    root_path = path;
    while (root_path.size() > 1 && root_path.back() == '/') root_path.pop_back();
    uid_t uid = geteuid();

    int slash_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (slash_fd < 0) return false;
    struct stat st{};
    if (fstat(slash_fd, &st) != 0) { close(slash_fd); return false; }
    auto base = std::make_unique<AncestorFd>();
    base->fd = slash_fd; base->dev = st.st_dev; base->ino = st.st_ino;
    ancestors.push_back(std::move(base));

    int cur_fd = slash_fd;
    size_t pos = 1;
    while (pos < root_path.size()) {
      size_t next = root_path.find('/', pos);
      std::string seg = (next == std::string::npos) ? root_path.substr(pos) : root_path.substr(pos, next - pos);
      if (seg.empty() || seg == "." || seg == "..") return false;
      int next_fd = sys_openat2(cur_fd, seg.c_str(), O_RDONLY | O_DIRECTORY, 0,
        RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS);
      if (next_fd < 0) return false;
      struct stat cst{};
      if (fstat(next_fd, &cst) != 0 || !S_ISDIR(cst.st_mode)) { close(next_fd); return false; }
      if (next == std::string::npos) {
        if (cst.st_uid != uid || (cst.st_mode & 0022) != 0) { close(next_fd); return false; }
        root_fd = next_fd;
        root_dev = cst.st_dev;
        root_ino = cst.st_ino;
        break;
      } else {
        if ((cst.st_mode & 0022) != 0 && !(cst.st_mode & S_ISVTX)) { close(next_fd); return false; }
        auto a = std::make_unique<AncestorFd>();
        a->fd = next_fd; a->dev = cst.st_dev; a->ino = cst.st_ino;
        cur_fd = next_fd;
        ancestors.push_back(std::move(a));
      }
      pos = next + 1;
    }
    if (root_fd < 0 && root_path == "/") return false;
    return root_fd >= 0;
  }

  int open_parent_dir(const std::vector<std::string>& parts, bool create_missing, std::string& leaf) {
    if (!verify_custody() || parts.empty()) return -1;
    leaf = parts.back();
    int cur = dup(root_fd);
    if (cur < 0) return -1;
    for (size_t i = 0; i + 1 < parts.size(); ++i) {
      if (create_missing) (void)mkdirat(cur, parts[i].c_str(), 0700);
      int next = sys_openat2(cur, parts[i].c_str(), O_RDONLY | O_DIRECTORY, 0,
        RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV);
      close(cur);
      if (next < 0) return -1;
      cur = next;
    }
    return cur;
  }
};

#endif

void finalize_opened_file(napi_env env, void* data, void* hint);

napi_value create_opened_file_value(napi_env env, napi_value self, NativeSession* s, OpenedFile* file) {
  file->session = s;
  if (napi_create_reference(env, self, 1, &file->session_ref) != napi_ok) {
    file->close();
    delete file;
    return nullptr;
  }
  napi_value value{};
  if (napi_create_external(env, file, finalize_opened_file, nullptr, &value) != napi_ok) {
    napi_delete_reference(env, file->session_ref);
    file->session_ref = nullptr;
    file->close();
    delete file;
    return nullptr;
  }
  s->opened_files.push_back(file);
  return value;
}

OpenedFile* unwrap_opened_file(napi_env env, NativeSession* s, napi_value value) {
  napi_valuetype type;
  if (napi_typeof(env, value, &type) != napi_ok || type != napi_external) {
    throw_err(env, "root_session_unverified_authority", "Invalid opened file handle");
    return nullptr;
  }
  void* raw = nullptr;
  if (napi_get_value_external(env, value, &raw) != napi_ok || !raw) {
    throw_err(env, "root_session_unverified_authority", "Invalid opened file handle");
    return nullptr;
  }
  auto* file = static_cast<OpenedFile*>(raw);
  if (std::find(s->opened_files.begin(), s->opened_files.end(), file) == s->opened_files.end() || file->closed) {
    throw_err(env, "root_session_unverified_authority", "Unowned or closed file handle");
    return nullptr;
  }
  return file;
}

void release_opened_file(NativeSession* s, OpenedFile* file) {
  file->close();
  file->session = nullptr; // The session will no longer visit it during shutdown.
  auto& files = s->opened_files;
  files.erase(std::remove(files.begin(), files.end(), file), files.end());
}

NativeSession* unwrap_session(napi_env env, napi_value this_val) {
  bool matches = false;
  if (napi_check_object_type_tag(env, this_val, &kRootSessionTag, &matches) != napi_ok || !matches) {
    napi_throw_error(env, "root_session_unverified_authority", "Invalid or forged RootSession handle");
    return nullptr;
  }
  NativeSession* s = nullptr;
  if (napi_unwrap(env, this_val, reinterpret_cast<void**>(&s)) != napi_ok || !s || s->closed) {
    napi_throw_error(env, "root_session_native_unavailable", "Native RootSession is closed or unavailable");
    return nullptr;
  }
  return s;
}

void finalize_session(napi_env /*env*/, void* data, void* /*hint*/) {
  delete static_cast<NativeSession*>(data);
}

void finalize_opened_file(napi_env env, void* data, void* /*hint*/) {
  auto* file = static_cast<OpenedFile*>(data);
  if (!file) return;
  if (file->session) {
    auto& files = file->session->opened_files;
    files.erase(std::remove(files.begin(), files.end(), file), files.end());
  }
  file->close();
  if (file->session_ref) napi_delete_reference(env, file->session_ref);
  delete file;
}

napi_value fn_open_child_dir(napi_env env, napi_callback_info info) {
  size_t argc = 1; napi_value argv[1]{}; napi_value self{};
  napi_get_cb_info(env, info, &argc, argv, &self, nullptr);
  NativeSession* s = unwrap_session(env, self);
  if (!s) return nullptr;
  std::string rel;
  if (argc < 1 || !get_utf8(env, argv[0], rel)) return throw_err(env, "root_session_unsafe_traversal", "Invalid relative directory");
  std::vector<std::string> parts;
  if (!split_safe_rel(rel, parts)) return throw_err(env, "root_session_unsafe_traversal", "Unsafe relative directory");
#ifdef _WIN32
  HANDLE dh = s->open_dir_chain(parts, true);
  if (dh == INVALID_HANDLE_VALUE) return throw_err(env, "root_session_unsafe_traversal", "Directory custody failed");
  CloseHandle(dh);
#else
  std::vector<std::string> with_dummy = parts; with_dummy.push_back("_");
  std::string leaf;
  int pfd = s->open_parent_dir(with_dummy, true, leaf);
  if (pfd < 0) return throw_err(env, "root_session_unsafe_traversal", "Directory custody failed");
  close(pfd);
#endif
  napi_value out; napi_get_boolean(env, true, &out); return out;
}

napi_value fn_enumerate_dir(napi_env env, napi_callback_info info) {
  size_t argc = 1; napi_value argv[1]{}; napi_value self{};
  napi_get_cb_info(env, info, &argc, argv, &self, nullptr);
  NativeSession* s = unwrap_session(env, self);
  if (!s) return nullptr;
  std::string rel;
  if (argc >= 1) {
    napi_valuetype t; napi_typeof(env, argv[0], &t);
    if (t == napi_string && !get_utf8(env, argv[0], rel)) return throw_err(env, "root_session_unsafe_traversal", "Invalid path");
  }
  napi_value arr; napi_create_array(env, &arr);
  uint32_t idx = 0;
#ifdef _WIN32
  std::vector<std::string> parts;
  if (!rel.empty() && !split_safe_rel(rel, parts)) return throw_err(env, "root_session_unsafe_traversal", "Unsafe directory");
  HANDLE dh = s->open_dir_chain(parts, false);
  if (dh == INVALID_HANDLE_VALUE) return throw_err(env, "root_session_unsafe_traversal", "Directory missing");
  // Enumerate through the exact held directory HANDLE via GetFileInformationByHandleEx(FileFullDirectoryInfo).
  std::vector<unsigned char> buf(65536);
  FILE_INFO_BY_HANDLE_CLASS cls = FileFullDirectoryRestartInfo;
  while (GetFileInformationByHandleEx(dh, cls, buf.data(), static_cast<DWORD>(buf.size()))) {
    cls = FileFullDirectoryInfo;
    size_t off = 0;
    for (;;) {
      auto* entry = reinterpret_cast<FILE_FULL_DIR_INFO*>(buf.data() + off);
      std::wstring wname(entry->FileName, entry->FileNameLength / sizeof(wchar_t));
      if (wname != L"." && wname != L"..") {
        std::string name = wide_to_utf8(wname);
        napi_value v; napi_create_string_utf8(env, name.c_str(), name.size(), &v);
        napi_set_element(env, arr, idx++, v);
      }
      if (entry->NextEntryOffset == 0) break;
      off += entry->NextEntryOffset;
    }
  }
  CloseHandle(dh);
#else
  if (!s->verify_custody()) return throw_err(env, "root_session_root_identity_changed", "Root identity changed");
  int dfd = -1;
  if (rel.empty()) dfd = dup(s->root_fd);
  else {
    std::vector<std::string> parts;
    if (!split_safe_rel(rel, parts)) return throw_err(env, "root_session_unsafe_traversal", "Unsafe directory");
    parts.push_back("_"); std::string leaf;
    dfd = s->open_parent_dir(parts, false, leaf);
  }
  if (dfd < 0) return throw_err(env, "root_session_unsafe_traversal", "Directory missing");
  DIR* d = fdopendir(dfd);
  if (!d) { close(dfd); return throw_err(env, "root_session_native_unavailable", "fdopendir failed"); }
  while (struct dirent* e = readdir(d)) {
    if (std::strcmp(e->d_name, ".") == 0 || std::strcmp(e->d_name, "..") == 0) continue;
    napi_value v; napi_create_string_utf8(env, e->d_name, NAPI_AUTO_LENGTH, &v);
    napi_set_element(env, arr, idx++, v);
  }
  closedir(d);
#endif
  return arr;
}

napi_value fn_open_contained_file(napi_env env, napi_callback_info info) {
  size_t argc = 1; napi_value argv[1]{}; napi_value self{};
  napi_get_cb_info(env, info, &argc, argv, &self, nullptr);
  NativeSession* s = unwrap_session(env, self);
  if (!s) return nullptr;
  std::string rel;
  if (argc < 1 || !get_utf8(env, argv[0], rel)) return throw_err(env, "root_session_unsafe_traversal", "Invalid path");
  std::vector<std::string> parts;
  if (!split_safe_rel(rel, parts)) return throw_err(env, "root_session_unsafe_traversal", "Unsafe path");
  napi_value obj; napi_create_object(env, &obj);
#ifdef _WIN32
  std::vector<std::string> dirs(parts.begin(), parts.end() - 1);
  HANDLE ph = s->open_dir_chain(dirs, false);
  if (ph == INVALID_HANDLE_VALUE) return throw_err(env, "root_session_unsafe_traversal", "Untrusted parent");
  HANDLE h = open_step_relative(ph, utf8_to_wide(parts.back()), GENERIC_WRITE | FILE_READ_ATTRIBUTES | FILE_READ_DATA | SYNCHRONIZE,
    FILE_SHARE_READ, FILE_OPEN, FILE_NON_DIRECTORY_FILE);
  bool can_sync = true;
  if (h == INVALID_HANDLE_VALUE) {
    // Preserve read access to read-only files; their durability sync still fails closed.
    h = open_step_relative(ph, utf8_to_wide(parts.back()), FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
      FILE_SHARE_READ, FILE_OPEN, FILE_NON_DIRECTORY_FILE);
    can_sync = false;
  }
  CloseHandle(ph);
  if (h == INVALID_HANDLE_VALUE) return throw_err(env, "root_session_native_unavailable", "Open failed");
  BY_HANDLE_FILE_INFORMATION info_b{};
  FILE_ATTRIBUTE_TAG_INFO tag{};
  bool ok = GetFileInformationByHandle(h, &info_b)
    && GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag))
    && !(info_b.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
    && !(tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
    && info_b.nNumberOfLinks == 1;
  if (!ok) { CloseHandle(h); return throw_err(env, "root_session_unsafe_traversal", "Untrusted file identity"); }
  auto* opened = new OpenedFile();
  opened->handle = h;
  opened->size = (static_cast<uint64_t>(info_b.nFileSizeHigh) << 32) | info_b.nFileSizeLow;
  opened->can_sync = can_sync;
  napi_value sz; napi_create_int64(env, static_cast<int64_t>(opened->size), &sz);
  napi_set_named_property(env, obj, "size", sz);
  napi_value file = create_opened_file_value(env, self, s, opened);
  if (!file) return throw_err(env, "root_session_native_unavailable", "File handle creation failed");
  napi_set_named_property(env, obj, "file", file);
#else
  std::string leaf;
  int pfd = s->open_parent_dir(parts, false, leaf);
  if (pfd < 0) return throw_err(env, "root_session_unsafe_traversal", "Untrusted parent");
  int ffd = sys_openat2(pfd, leaf.c_str(), O_RDONLY | O_NONBLOCK, 0, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV);
  close(pfd);
  if (ffd < 0) return throw_err(env, "root_session_native_unavailable", "Open failed");
  struct stat st{};
  bool ok = fstat(ffd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1;
  if (!ok) { close(ffd); return throw_err(env, "root_session_unsafe_traversal", "Untrusted file identity"); }
  auto* opened = new OpenedFile();
  opened->fd = ffd;
  opened->size = static_cast<uint64_t>(st.st_size);
  napi_value sz; napi_create_int64(env, static_cast<int64_t>(opened->size), &sz);
  napi_set_named_property(env, obj, "size", sz);
  napi_value file = create_opened_file_value(env, self, s, opened);
  if (!file) return throw_err(env, "root_session_native_unavailable", "File handle creation failed");
  napi_set_named_property(env, obj, "file", file);
#endif
  return obj;
}

napi_value fn_read_opened_file(napi_env env, napi_callback_info info) {
  size_t argc = 1; napi_value argv[1]{}; napi_value self{};
  napi_get_cb_info(env, info, &argc, argv, &self, nullptr);
  NativeSession* s = unwrap_session(env, self);
  if (!s) return nullptr;
  if (argc < 1) return throw_err(env, "root_session_unverified_authority", "Opened file handle required");
  OpenedFile* file = unwrap_opened_file(env, s, argv[0]);
  if (!file) return nullptr;
  if (!s->verify_custody()) return throw_err(env, "root_session_root_identity_changed", "Root identity changed");
  uint64_t size = file->size;
  if (size > 64ULL * 1024 * 1024) return throw_err(env, "root_session_native_unavailable", "File too large");
#ifdef _WIN32
  void* data = nullptr; napi_value buf{};
  napi_create_buffer(env, static_cast<size_t>(size), &data, &buf);
  LARGE_INTEGER start{};
  if (!SetFilePointerEx(file->handle, start, nullptr, FILE_BEGIN)) return throw_err(env, "root_session_native_unavailable", "Read seek failed");
  DWORD got = 0;
  bool ok = (size == 0) || (ReadFile(file->handle, data, static_cast<DWORD>(size), &got, nullptr) && got == size);
  if (!ok) return throw_err(env, "root_session_native_unavailable", "ReadFile failed");
  return buf;
#else
  void* data = nullptr; napi_value buf{};
  napi_create_buffer(env, static_cast<size_t>(size), &data, &buf);
  size_t off = 0;
  while (off < static_cast<size_t>(size)) {
    ssize_t r = pread(file->fd, static_cast<char*>(data) + off, static_cast<size_t>(size) - off, static_cast<off_t>(off));
    if (r <= 0) return throw_err(env, "root_session_native_unavailable", "read failed");
    off += static_cast<size_t>(r);
  }
  return buf;
#endif
}

napi_value fn_create_exclusive(napi_env env, napi_callback_info info) {
  size_t argc = 2; napi_value argv[2]{}; napi_value self{};
  napi_get_cb_info(env, info, &argc, argv, &self, nullptr);
  NativeSession* s = unwrap_session(env, self);
  if (!s) return nullptr;
  std::string rel;
  if (argc < 2 || !get_utf8(env, argv[0], rel)) return throw_err(env, "root_session_unsafe_traversal", "Invalid path");
  bool is_buf = false;
  if (napi_is_buffer(env, argv[1], &is_buf) != napi_ok || !is_buf) return throw_err(env, "root_session_native_unavailable", "Buffer required");
  void* data = nullptr; size_t len = 0;
  napi_get_buffer_info(env, argv[1], &data, &len);
  std::vector<std::string> parts;
  if (!split_safe_rel(rel, parts)) return throw_err(env, "root_session_unsafe_traversal", "Unsafe path");
#ifdef _WIN32
  std::vector<std::string> dirs(parts.begin(), parts.end() - 1);
  HANDLE ph = s->open_dir_chain(dirs, true);
  if (ph == INVALID_HANDLE_VALUE) return throw_err(env, "root_session_unsafe_traversal", "Untrusted parent");
  NTSTATUS ntst = 0;
  HANDLE h = open_step_relative(ph, utf8_to_wide(parts.back()), FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
    0, FILE_CREATE, FILE_NON_DIRECTORY_FILE, &ntst);
  CloseHandle(ph);
  if (h == INVALID_HANDLE_VALUE) {
    bool collision = (ntst == static_cast<NTSTATUS>(0xC0000035L)); // STATUS_OBJECT_NAME_COLLISION
    return throw_err(env, collision ? "root_session_no_replace_conflict" : "root_session_native_unavailable", "Exclusive create failed");
  }
  DWORD wrote = 0;
  bool ok = (len == 0) || (WriteFile(h, data, static_cast<DWORD>(len), &wrote, nullptr) && wrote == len);
  if (ok) ok = FlushFileBuffers(h) != 0;
  CloseHandle(h);
  if (!ok) return throw_err(env, "root_session_durability_indeterminate", "Write/flush failed");
#else
  std::string leaf;
  int pfd = s->open_parent_dir(parts, true, leaf);
  if (pfd < 0) return throw_err(env, "root_session_unsafe_traversal", "Untrusted parent");
  // Write into an unnamed O_TMPFILE inode so no other process can open the
  // payload by name while it is being written; it gets a name only after the
  // bytes are durable, via an atomic no-replace linkat.
  // Filesystems without O_TMPFILE, or a runtime without /proc, keep the
  // previous named O_EXCL stage instead of losing createExclusiveFile.
  bool named_stage = faccessat(AT_FDCWD, "/proc/self/fd", X_OK, 0) != 0;
  int ffd = -1;
  if (!named_stage) {
    ffd = sys_openat2(pfd, ".", O_WRONLY | O_TMPFILE, 0600,
      RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV);
    if (ffd < 0 && (errno == EOPNOTSUPP || errno == EISDIR || errno == EINVAL)) named_stage = true;
  }
  if (named_stage) {
    ffd = sys_openat2(pfd, leaf.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600,
      RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV);
  }
  if (ffd < 0) {
    int e = errno; close(pfd);
    return throw_err(env, e == EEXIST ? "root_session_no_replace_conflict" : "root_session_native_unavailable", "Exclusive create failed");
  }
  size_t off = 0;
  bool ok = true;
  while (off < len) {
    ssize_t w = write(ffd, static_cast<const char*>(data) + off, len - off);
    if (w <= 0) { ok = false; break; }
    off += static_cast<size_t>(w);
  }
  if (ok && fsync(ffd) != 0) ok = false;
  if (!ok) { close(ffd); close(pfd); return throw_err(env, "root_session_durability_indeterminate", "Write/fsync failed"); }
  char proc_fd[64];
  std::snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", ffd);
  if (!named_stage && linkat(AT_FDCWD, proc_fd, pfd, leaf.c_str(), AT_SYMLINK_FOLLOW) != 0) {
    int e = errno; close(ffd); close(pfd);
    return throw_err(env, e == EEXIST ? "root_session_no_replace_conflict" : "root_session_native_unavailable", "Exclusive create failed");
  }
  if (fsync(pfd) != 0) ok = false;
  close(ffd); close(pfd);
  if (!ok) return throw_err(env, "root_session_durability_indeterminate", "Parent fsync failed");
#endif
  napi_value out; napi_get_boolean(env, true, &out); return out;
}

napi_value fn_rename_no_replace(napi_env env, napi_callback_info info) {
  size_t argc = 2; napi_value argv[2]{}; napi_value self{};
  napi_get_cb_info(env, info, &argc, argv, &self, nullptr);
  NativeSession* s = unwrap_session(env, self);
  if (!s) return nullptr;
  std::string src_rel, dst_rel;
  if (argc < 2 || !get_utf8(env, argv[0], src_rel) || !get_utf8(env, argv[1], dst_rel))
    return throw_err(env, "root_session_unsafe_traversal", "Invalid paths");
  std::vector<std::string> src_p, dst_p;
  if (!split_safe_rel(src_rel, src_p) || !split_safe_rel(dst_rel, dst_p))
    return throw_err(env, "root_session_unsafe_traversal", "Unsafe paths");
#ifdef _WIN32
  std::vector<std::string> sdirs(src_p.begin(), src_p.end() - 1);
  std::vector<std::string> ddirs(dst_p.begin(), dst_p.end() - 1);
  HANDLE sph = s->open_dir_chain(sdirs, false);
  HANDLE dph = s->open_dir_chain(ddirs, true);
  if (sph == INVALID_HANDLE_VALUE || dph == INVALID_HANDLE_VALUE) {
    if (sph != INVALID_HANDLE_VALUE) CloseHandle(sph);
    if (dph != INVALID_HANDLE_VALUE) CloseHandle(dph);
    return throw_err(env, "root_session_unsafe_traversal", "Untrusted parent");
  }
  HANDLE h = open_step_relative(sph, utf8_to_wide(src_p.back()), DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0);
  CloseHandle(sph);
  if (h == INVALID_HANDLE_VALUE) { CloseHandle(dph); return throw_err(env, "root_session_native_unavailable", "Source open failed"); }
  BY_HANDLE_FILE_INFORMATION b{};
  if (!GetFileInformationByHandle(h, &b) || (b.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
      || (!(b.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && b.nNumberOfLinks != 1)) {
    CloseHandle(h); CloseHandle(dph);
    return throw_err(env, "root_session_unsafe_traversal", "Refusing untrusted rename source");
  }
  std::wstring dst_leaf = utf8_to_wide(dst_p.back());
  std::vector<unsigned char> buf(sizeof(FILE_RENAME_INFO) + dst_leaf.size() * sizeof(wchar_t));
  auto* ri = reinterpret_cast<FILE_RENAME_INFO*>(buf.data());
  ri->ReplaceIfExists = FALSE;
  ri->RootDirectory = dph;
  ri->FileNameLength = static_cast<DWORD>(dst_leaf.size() * sizeof(wchar_t));
  std::memcpy(ri->FileName, dst_leaf.data(), ri->FileNameLength);
  using NtSetInfoFn = NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
  static NtSetInfoFn nt_set_info = reinterpret_cast<NtSetInfoFn>(
    GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationFile"));
  IO_STATUS_BLOCK iosb{};
  NTSTATUS st = nt_set_info
    ? nt_set_info(h, &iosb, ri, static_cast<ULONG>(buf.size()), 10 /* FileRenameInformation */)
    : static_cast<NTSTATUS>(0xC0000001L);
  CloseHandle(h); CloseHandle(dph);
  if (!NT_SUCCESS(st)) {
    return throw_err(env, (st == static_cast<NTSTATUS>(0xC0000035L)) /* STATUS_OBJECT_NAME_COLLISION */
      ? "root_session_no_replace_conflict" : "root_session_native_unavailable", "No-replace rename failed");
  }
#else
  std::string sl, dl;
  int sp = s->open_parent_dir(src_p, false, sl);
  int dp = s->open_parent_dir(dst_p, true, dl);
  if (sp < 0 || dp < 0) {
    if (sp >= 0) close(sp); if (dp >= 0) close(dp);
    return throw_err(env, "root_session_unsafe_traversal", "Untrusted parent");
  }
  struct stat sst{};
  if (fstatat(sp, sl.c_str(), &sst, AT_SYMLINK_NOFOLLOW) != 0 || S_ISLNK(sst.st_mode)
      || (S_ISREG(sst.st_mode) && sst.st_nlink != 1)) {
    close(sp); close(dp);
    return throw_err(env, "root_session_unsafe_traversal", "Refusing untrusted rename source");
  }
  long rc = syscall(SYS_renameat2, sp, sl.c_str(), dp, dl.c_str(), RENAME_NOREPLACE);
  int e = errno;
  if (rc != 0) {
    close(sp); close(dp);
    return throw_err(env, (e == EEXIST || e == ENOTEMPTY)
      ? "root_session_no_replace_conflict" : "root_session_native_unavailable", "renameat2 RENAME_NOREPLACE failed");
  }
  // renameat2 is pathname-based: a same-UID writer could swap the source
  // leaf between fstatat() and the rename. Accept only the inode we checked;
  // otherwise move the foreign entry back without replacing anything.
  struct stat moved{};
  if (fstatat(dp, dl.c_str(), &moved, AT_SYMLINK_NOFOLLOW) != 0
      || moved.st_dev != sst.st_dev || moved.st_ino != sst.st_ino
      || (moved.st_mode & S_IFMT) != (sst.st_mode & S_IFMT)) {
    bool restored = syscall(SYS_renameat2, dp, dl.c_str(), sp, sl.c_str(), RENAME_NOREPLACE) == 0;
    (void)fsync(dp); (void)fsync(sp);
    close(sp); close(dp);
    if (!restored) return throw_err(env, "root_session_durability_indeterminate", "Foreign rename source could not be restored");
    return throw_err(env, "root_session_unsafe_traversal", "Rename source changed during rename");
  }
  bool synced = fsync(sp) == 0;
  if (fsync(dp) != 0) synced = false;
  close(sp); close(dp);
  if (!synced) return throw_err(env, "root_session_durability_indeterminate", "Rename parent fsync failed");
#endif
  napi_value out; napi_get_boolean(env, true, &out); return out;
}

napi_value fn_remove_entry(napi_env env, napi_callback_info info) {
  size_t argc = 1; napi_value argv[1]{}; napi_value self{};
  napi_get_cb_info(env, info, &argc, argv, &self, nullptr);
  NativeSession* s = unwrap_session(env, self);
  if (!s) return nullptr;
  std::string rel;
  if (argc < 1 || !get_utf8(env, argv[0], rel)) return throw_err(env, "root_session_unsafe_traversal", "Invalid path");
  std::vector<std::string> parts;
  if (!split_safe_rel(rel, parts)) return throw_err(env, "root_session_unsafe_traversal", "Unsafe path");
#ifdef _WIN32
  std::vector<std::string> dirs(parts.begin(), parts.end() - 1);
  HANDLE ph = s->open_dir_chain(dirs, false);
  if (ph == INVALID_HANDLE_VALUE) return throw_err(env, "root_session_unsafe_traversal", "Untrusted parent");
  HANDLE h = open_step_relative(ph, utf8_to_wide(parts.back()), DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
    FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0);
  CloseHandle(ph);
  if (h == INVALID_HANDLE_VALUE) return throw_err(env, "root_session_native_unavailable", "Open for delete failed");
  FILE_ATTRIBUTE_TAG_INFO tag{};
  BY_HANDLE_FILE_INFORMATION b{};
  if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag))
      || !GetFileInformationByHandle(h, &b)
      || (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
      || (!(b.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && b.nNumberOfLinks != 1)) {
    CloseHandle(h); return throw_err(env, "root_session_unsafe_traversal", "Refusing unsafe remove");
  }
  FILE_DISPOSITION_INFO disp{}; disp.DeleteFile = TRUE;
  bool ok = SetFileInformationByHandle(h, FileDispositionInfo, &disp, sizeof(disp)) != 0;
  CloseHandle(h);
  if (!ok) return throw_err(env, "root_session_native_unavailable", "Remove failed");
#else
  std::string leaf;
  int pfd = s->open_parent_dir(parts, false, leaf);
  if (pfd < 0) return throw_err(env, "root_session_unsafe_traversal", "Untrusted parent");
  struct stat st{};
  if (fstatat(pfd, leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0 || S_ISLNK(st.st_mode)
      || (S_ISREG(st.st_mode) && st.st_nlink != 1)) {
    close(pfd); return throw_err(env, "root_session_unsafe_traversal", "Refusing unsafe remove");
  }
  // unlinkat() is pathname-based. First move the leaf to an unpredictable
  // private name with RENAME_NOREPLACE, confirm it is still the inode checked
  // above, and only then unlink it; a swapped-in foreign entry is moved back.
  if (S_ISDIR(st.st_mode)) {
    // rmdir only removes an empty directory; no foreign bytes can be lost.
    int drc = unlinkat(pfd, leaf.c_str(), AT_REMOVEDIR);
    bool dsynced = drc == 0 && fsync(pfd) == 0;
    close(pfd);
    if (drc != 0) return throw_err(env, "root_session_native_unavailable", "unlinkat failed");
    if (!dsynced) return throw_err(env, "root_session_durability_indeterminate", "Remove parent fsync failed");
    napi_value dout; napi_get_boolean(env, true, &dout); return dout;
  }
  unsigned char rnd[16];
  ssize_t got = -1;
  do { got = getrandom(rnd, sizeof(rnd), 0); } while (got < 0 && errno == EINTR);
  if (got != static_cast<ssize_t>(sizeof(rnd))) {
    close(pfd); return throw_err(env, "root_session_native_unavailable", "Remove quarantine name unavailable");
  }
  std::string qname = ".rootark-rm-";
  static const char kHex[] = "0123456789abcdef";
  for (unsigned char b : rnd) { qname += kHex[b >> 4]; qname += kHex[b & 15]; }
  if (syscall(SYS_renameat2, pfd, leaf.c_str(), pfd, qname.c_str(), RENAME_NOREPLACE) != 0) {
    close(pfd); return throw_err(env, "root_session_native_unavailable", "Remove quarantine rename failed");
  }
  struct stat qst{};
  if (fstatat(pfd, qname.c_str(), &qst, AT_SYMLINK_NOFOLLOW) != 0
      || qst.st_dev != st.st_dev || qst.st_ino != st.st_ino
      || (qst.st_mode & S_IFMT) != (st.st_mode & S_IFMT)
      || (S_ISREG(qst.st_mode) && qst.st_nlink != 1)) {
    bool restored = syscall(SYS_renameat2, pfd, qname.c_str(), pfd, leaf.c_str(), RENAME_NOREPLACE) == 0;
    (void)fsync(pfd);
    close(pfd);
    if (!restored) return throw_err(env, "root_session_durability_indeterminate", "Foreign remove target could not be restored");
    return throw_err(env, "root_session_unsafe_traversal", "Remove target changed before unlink");
  }
  int rc = unlinkat(pfd, qname.c_str(), 0);
  if (rc != 0) {
    bool restored = syscall(SYS_renameat2, pfd, qname.c_str(), pfd, leaf.c_str(), RENAME_NOREPLACE) == 0;
    close(pfd);
    return throw_err(env, restored ? "root_session_native_unavailable" : "root_session_durability_indeterminate", "unlinkat failed");
  }
  bool synced = fsync(pfd) == 0;
  close(pfd);
  if (!synced) return throw_err(env, "root_session_durability_indeterminate", "Remove parent fsync failed");
#endif
  napi_value out; napi_get_boolean(env, true, &out); return out;
}

napi_value fn_sync_file_or_dir(napi_env env, napi_callback_info info) {
  size_t argc = 1; napi_value argv[1]{}; napi_value self{};
  napi_get_cb_info(env, info, &argc, argv, &self, nullptr);
  NativeSession* s = unwrap_session(env, self);
  if (!s) return nullptr;
  if (!s->verify_custody()) return throw_err(env, "root_session_root_identity_changed", "Root identity changed");
  std::string rel;
  if (argc >= 1) {
    napi_valuetype t; napi_typeof(env, argv[0], &t);
    if (t == napi_string && !get_utf8(env, argv[0], rel)) return throw_err(env, "root_session_unsafe_traversal", "Invalid path");
  }
#ifdef _WIN32
  if (!rel.empty()) {
    std::vector<std::string> parts;
    if (!split_safe_rel(rel, parts)) return throw_err(env, "root_session_unsafe_traversal", "Unsafe path");
    std::vector<std::string> dirs(parts.begin(), parts.end() - 1);
    HANDLE ph = s->open_dir_chain(dirs, false);
    if (ph == INVALID_HANDLE_VALUE) return throw_err(env, "root_session_unsafe_traversal", "Untrusted parent");
    HANDLE h = open_step_relative(ph, utf8_to_wide(parts.back()), GENERIC_WRITE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN, 0);
    CloseHandle(ph);
    if (h == INVALID_HANDLE_VALUE) return throw_err(env, "root_session_durability_indeterminate", "Sync open failed");
    bool flushed = FlushFileBuffers(h) != 0;
    CloseHandle(h);
    if (!flushed) return throw_err(env, "root_session_durability_indeterminate", "FlushFileBuffers failed");
  } else {
    if (!FlushFileBuffers(s->root_handle)) return throw_err(env, "root_session_durability_indeterminate", "Root FlushFileBuffers failed");
  }
#else
  if (!rel.empty()) {
    std::vector<std::string> parts;
    if (!split_safe_rel(rel, parts)) return throw_err(env, "root_session_unsafe_traversal", "Unsafe path");
    std::string leaf;
    int pfd = s->open_parent_dir(parts, false, leaf);
    if (pfd < 0) return throw_err(env, "root_session_unsafe_traversal", "Untrusted parent");
    int ffd = sys_openat2(pfd, leaf.c_str(), O_RDONLY | O_NONBLOCK, 0, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV);
    if (ffd < 0) { close(pfd); return throw_err(env, "root_session_durability_indeterminate", "Sync open failed"); }
    if (fsync(ffd) != 0) { close(ffd); close(pfd); return throw_err(env, "root_session_durability_indeterminate", "fsync failed"); }
    close(ffd);
    if (fsync(pfd) != 0) { close(pfd); return throw_err(env, "root_session_durability_indeterminate", "dir fsync failed"); }
    close(pfd);
  } else {
    if (fsync(s->root_fd) != 0) return throw_err(env, "root_session_durability_indeterminate", "root fsync failed");
  }
#endif
  napi_value out; napi_get_boolean(env, true, &out); return out;
}

napi_value fn_sync_opened_file(napi_env env, napi_callback_info info) {
  size_t argc = 1; napi_value argv[1]{}; napi_value self{};
  napi_get_cb_info(env, info, &argc, argv, &self, nullptr);
  NativeSession* s = unwrap_session(env, self);
  if (!s) return nullptr;
  if (argc < 1) return throw_err(env, "root_session_unverified_authority", "Opened file handle required");
  OpenedFile* file = unwrap_opened_file(env, s, argv[0]);
  if (!file) return nullptr;
  if (!s->verify_custody()) return throw_err(env, "root_session_durability_indeterminate", "Custody lost");
#ifdef _WIN32
  if (!file->can_sync) return throw_err(env, "root_session_durability_indeterminate", "File was opened read-only");
  if (!FlushFileBuffers(file->handle)) return throw_err(env, "root_session_durability_indeterminate", "FlushFileBuffers failed");
#else
  if (fsync(file->fd) != 0) return throw_err(env, "root_session_durability_indeterminate", "fsync failed");
#endif
  release_opened_file(s, file);
  napi_value out; napi_get_boolean(env, true, &out); return out;
}

napi_value fn_reacquire_root(napi_env env, napi_callback_info info) {
  napi_value self{}; size_t argc = 0;
  napi_get_cb_info(env, info, &argc, nullptr, &self, nullptr);
  NativeSession* s = unwrap_session(env, self);
  if (!s) return nullptr;
  if (!s->verify_custody()) return throw_err(env, "root_session_cold_reopen_unverified", "Root identity mismatch");
  napi_value out; napi_get_boolean(env, true, &out); return out;
}

napi_value fn_commit_durable_recovery(napi_env env, napi_callback_info info) {
  napi_value self{}; size_t argc = 0;
  napi_get_cb_info(env, info, &argc, nullptr, &self, nullptr);
  NativeSession* s = unwrap_session(env, self);
  if (!s) return nullptr;
  if (!s->verify_custody()) return throw_err(env, "root_session_durability_indeterminate", "Custody lost");
#ifdef _WIN32
  if (!FlushFileBuffers(s->root_handle)) return throw_err(env, "root_session_durability_indeterminate", "Root FlushFileBuffers failed");
#else
  if (fsync(s->root_fd) != 0) return throw_err(env, "root_session_durability_indeterminate", "root fsync failed");
#endif
  napi_value out; napi_get_boolean(env, true, &out); return out;
}

napi_value fn_close(napi_env env, napi_callback_info info) {
  napi_value self{}; size_t argc = 0;
  napi_get_cb_info(env, info, &argc, nullptr, &self, nullptr);
  bool matches = false;
  if (napi_check_object_type_tag(env, self, &kRootSessionTag, &matches) != napi_ok || !matches) {
    return throw_err(env, "root_session_unverified_authority", "Invalid session");
  }
  NativeSession* s = nullptr;
  if (napi_unwrap(env, self, reinterpret_cast<void**>(&s)) == napi_ok && s) s->close_all();
  napi_value out; napi_get_boolean(env, true, &out); return out;
}

napi_value fn_cfapi_connect(napi_env env, napi_callback_info info) {
  napi_value self{}; size_t argc = 0;
  napi_get_cb_info(env, info, &argc, nullptr, &self, nullptr);
  NativeSession* s = unwrap_session(env, self);
  if (!s) return nullptr;
  if (!s->verify_custody()) return throw_err(env, "root_session_root_identity_changed", "Custody lost");
#ifdef _WIN32
  if (s->cf_connected) { napi_value out; napi_get_boolean(env, true, &out); return out; }
  CF_SYNC_REGISTRATION reg{};
  reg.StructSize = sizeof(reg);
  reg.ProviderName = L"RootArkSync";
  reg.ProviderVersion = L"1.0";
  reg.ProviderId = { 0x8b6e4c11, 0x3f22, 0x4a91, { 0x91, 0x22, 0x7a, 0x4b, 0x10, 0x88, 0x01, 0x66 } };
  CF_SYNC_POLICIES pol{};
  pol.StructSize = sizeof(pol);
  pol.Hydration.Primary = CF_HYDRATION_POLICY_FULL;
  pol.Population.Primary = CF_POPULATION_POLICY_PARTIAL;
  pol.InSync = CF_INSYNC_POLICY_PRESERVE_INSYNC_FOR_SYNC_ENGINE;
  pol.HardLink = CF_HARDLINK_POLICY_NONE;
  HRESULT hr = CfRegisterSyncRoot(s->root_path.c_str(), &reg, &pol, CF_REGISTER_FLAG_UPDATE);
  if (FAILED(hr)) return throw_err(env, "root_session_native_unavailable", "CfRegisterSyncRoot failed");
  CF_CALLBACK_REGISTRATION cbs[] = { CF_CALLBACK_REGISTRATION_END };
  hr = CfConnectSyncRoot(s->root_path.c_str(), cbs, s, CF_CONNECT_FLAG_NONE, &s->cf_conn);
  if (FAILED(hr)) {
    CfUnregisterSyncRoot(s->root_path.c_str());
    return throw_err(env, "root_session_native_unavailable", "CfConnectSyncRoot failed");
  }
  s->cf_connected = true;
  s->cf_root = s->root_path;
  napi_value out; napi_get_boolean(env, true, &out); return out;
#else
  return throw_err(env, "root_session_native_unavailable", "CFAPI is Windows-only");
#endif
}

napi_value fn_open_root(napi_env env, napi_callback_info info) {
  size_t argc = 1; napi_value argv[1]{};
  napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
  std::string root_path;
  if (argc < 1 || !get_utf8(env, argv[0], root_path))
    return throw_err(env, "root_session_untrusted_root", "Root path string required");

  auto session = std::make_unique<NativeSession>();
  if (!session->open_root(root_path)) {
    return throw_err(env, "root_session_untrusted_root", "Failed to pin native root and ancestors");
  }

  napi_value obj{};
  if (napi_create_object(env, &obj) != napi_ok) return nullptr;
  NativeSession* raw = session.release();
  if (napi_wrap(env, obj, raw, finalize_session, nullptr, nullptr) != napi_ok) {
    delete raw;
    return nullptr;
  }
  if (napi_type_tag_object(env, obj, &kRootSessionTag) != napi_ok) return nullptr;

  const napi_property_descriptor props[] = {
    { "openChildDirectory", nullptr, fn_open_child_dir, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "enumerateDirectory", nullptr, fn_enumerate_dir, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "openContainedFile", nullptr, fn_open_contained_file, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "readOpenedFile", nullptr, fn_read_opened_file, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "createExclusiveFile", nullptr, fn_create_exclusive, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "renameNoReplace", nullptr, fn_rename_no_replace, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "removeEntry", nullptr, fn_remove_entry, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "syncOpenedFile", nullptr, fn_sync_opened_file, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "syncDirectory", nullptr, fn_sync_file_or_dir, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "reacquireRoot", nullptr, fn_reacquire_root, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "commitDurableRecovery", nullptr, fn_commit_durable_recovery, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "close", nullptr, fn_close, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "cfapiConnect", nullptr, fn_cfapi_connect, nullptr, nullptr, nullptr, napi_default, nullptr },
  };
  napi_define_properties(env, obj, sizeof(props) / sizeof(props[0]), props);
  return obj;
}

napi_value fn_is_verified(napi_env env, napi_callback_info info) {
  size_t argc = 1; napi_value argv[1]{};
  napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
  bool matches = false;
  if (argc >= 1) {
    napi_valuetype t;
    if (napi_typeof(env, argv[0], &t) == napi_ok && t == napi_object) {
      if (napi_check_object_type_tag(env, argv[0], &kRootSessionTag, &matches) != napi_ok) matches = false;
      if (matches) {
        NativeSession* s = nullptr;
        if (napi_unwrap(env, argv[0], reinterpret_cast<void**>(&s)) != napi_ok || !s || s->closed) matches = false;
      }
    }
  }
  napi_value out; napi_get_boolean(env, matches, &out); return out;
}

napi_value init(napi_env env, napi_value exports) {
  const napi_property_descriptor props[] = {
    { "openRootFromTrustedParent", nullptr, fn_open_root, nullptr, nullptr, nullptr, napi_default, nullptr },
    { "isVerifiedSession", nullptr, fn_is_verified, nullptr, nullptr, nullptr, napi_default, nullptr },
  };
  napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props);
  return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init)

} // namespace
