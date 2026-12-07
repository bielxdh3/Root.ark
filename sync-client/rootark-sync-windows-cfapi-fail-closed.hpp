#pragma once

// CFAPI callback registration for RootSession while authenticated hydration
// is unavailable. FETCH_DATA is completed as a failure with no data buffer.
#include <Windows.h>
#include <winternl.h>
#include <cfapi.h>
#include <cstddef>

namespace rootark_cfapi_fail_closed {
constexpr NTSTATUS kDenied = static_cast<NTSTATUS>(0xC000CF12UL);
using Execute = HRESULT(WINAPI *)(const CF_OPERATION_INFO*, CF_OPERATION_PARAMETERS*);
using FailureReporter = void (*)(HRESULT);

inline void reportExecuteFailure(HRESULT) {
  OutputDebugStringW(L"Root.ark: CFAPI denial completion failed.\n");
}

struct CallbackContext {
  Execute execute = nullptr;
  FailureReporter reportFailure = reportExecuteFailure;
};

inline void CALLBACK denyFetch(const CF_CALLBACK_INFO* info,
    const CF_CALLBACK_PARAMETERS* params) {
  if (!info || !params || !info->CallbackContext) return;
  const auto* context = static_cast<const CallbackContext*>(info->CallbackContext);
  if (!context->execute) return;

  CF_OPERATION_INFO op{};
  op.StructSize = sizeof(op);
  op.Type = CF_OPERATION_TYPE_TRANSFER_DATA;
  op.ConnectionKey = info->ConnectionKey;
  op.TransferKey = info->TransferKey;
  op.RequestKey = info->RequestKey;

  CF_OPERATION_PARAMETERS failure{};
  failure.ParamSize = static_cast<ULONG>(offsetof(CF_OPERATION_PARAMETERS, TransferData)
    + sizeof(failure.TransferData));
  failure.TransferData.Flags = CF_OPERATION_TRANSFER_DATA_FLAG_NONE;
  failure.TransferData.CompletionStatus = kDenied;
  failure.TransferData.Buffer = nullptr;
  const auto& requested = params->FetchData;
  if (requested.RequiredFileOffset.QuadPart >= 0 && requested.RequiredLength.QuadPart > 0) {
    failure.TransferData.Offset = requested.RequiredFileOffset;
    failure.TransferData.Length = requested.RequiredLength;
  }
  const HRESULT result = context->execute(&op, &failure);
  if (FAILED(result) && context->reportFailure) context->reportFailure(result);
}

inline void CALLBACK cancelFetch(const CF_CALLBACK_INFO*, const CF_CALLBACK_PARAMETERS*) {
  // denyFetch completes synchronously. There is no pending transfer to cancel.
}

inline const CF_CALLBACK_REGISTRATION kCallbacks[] = {
  {CF_CALLBACK_TYPE_FETCH_DATA, denyFetch},
  {CF_CALLBACK_TYPE_CANCEL_FETCH_DATA, cancelFetch},
  CF_CALLBACK_REGISTRATION_END,
};
} // namespace rootark_cfapi_fail_closed
