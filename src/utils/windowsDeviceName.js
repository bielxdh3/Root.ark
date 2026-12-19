"use strict";

function isReservedWindowsDeviceName(fileName) {
  const trimDeviceSuffix = (value) => {
    let end = value.length;
    while (end > 0 && (value[end - 1] === "." || value[end - 1] === " ")) end -= 1;
    return value.slice(0, end);
  };
  const name = trimDeviceSuffix(String(fileName || "").trim());
  const dot = name.indexOf(".");
  const device = trimDeviceSuffix(dot === -1 ? name : name.slice(0, dot)).toUpperCase();
  return /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])$/.test(device);
}

module.exports = { isReservedWindowsDeviceName };
