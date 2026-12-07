// CFAPI callback ABI exercise. This binary can ONLY run the in-process
// --self-test: it never registers or connects a sync root, creates placeholders,
// or accesses a CEK. Its only transfer completion is a failed status with NULL data.
#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <winternl.h>
#include <cfapi.h>
#include <cstdio>
#include <cstring>
#include <cstddef>
#include "rootark-sync-windows-cfapi-fail-closed.hpp"

namespace {
using namespace rootark_cfapi_fail_closed;

unsigned int gFailedCompletions = 0;
unsigned int gBytesTransferred = 0;
unsigned int gExecuteFailuresReported = 0;
HRESULT gMockExecuteResult = S_OK;
HRESULT WINAPI mockExecute(const CF_OPERATION_INFO* op, CF_OPERATION_PARAMETERS* params) {
  if (!op || !params || op->Type != CF_OPERATION_TYPE_TRANSFER_DATA
      || params->ParamSize != offsetof(CF_OPERATION_PARAMETERS, TransferData) + sizeof(params->TransferData)
      || params->TransferData.CompletionStatus != kDenied
      || params->TransferData.Buffer != nullptr
      || params->TransferData.Offset.QuadPart != 0
      || params->TransferData.Length.QuadPart != 16) {
    ++gBytesTransferred;
    return E_FAIL;
  }
  ++gFailedCompletions;
  return gMockExecuteResult;
}
void reportMockExecuteFailure(HRESULT result) {
  if (FAILED(result)) ++gExecuteFailuresReported;
}
} // namespace

int main(int argc, char** argv) {
  if (argc != 2 || std::strcmp(argv[1], "--self-test") != 0) return 2;
  CF_PLATFORM_INFO platform{};
  if (FAILED(CfGetPlatformInfo(&platform)) || platform.BuildNumber < 16299) return 5;
  if (kCallbacks[0].Type != CF_CALLBACK_TYPE_FETCH_DATA
      || kCallbacks[1].Type != CF_CALLBACK_TYPE_CANCEL_FETCH_DATA
      || kCallbacks[2].Type != CF_CALLBACK_TYPE_NONE) return 3;
  CallbackContext context{mockExecute, reportMockExecuteFailure};
  CF_CALLBACK_INFO info{};
  info.StructSize = sizeof(info);
  info.CallbackContext = &context;
  CF_CALLBACK_PARAMETERS request{};
  request.ParamSize = sizeof(request);
  request.FetchData.RequiredFileOffset.QuadPart = 0;
  request.FetchData.RequiredLength.QuadPart = 16;
  kCallbacks[0].Callback(&info, &request);
  gMockExecuteResult = E_FAIL;
  kCallbacks[0].Callback(&info, &request);
  if (gFailedCompletions != 2 || gBytesTransferred != 0 || gExecuteFailuresReported != 1) return 4;
  std::printf("{\"nativeCallback\":\"FETCH_DATA\",\"platformBuild\":%lu,\"failedTransferCompletions\":%u,\"executeFailuresReported\":%u,\"dataBytesTransferred\":%u,\"syncRootRegistered\":false}\n", platform.BuildNumber, gFailedCompletions, gExecuteFailuresReported, gBytesTransferred);
  return 0;
}
