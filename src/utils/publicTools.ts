export function analyzeImei(input: string) {
  const imei = input.replace(/[\\s-]/g, "");
  if (!/^\\d{14,16}$/.test(imei)) throw new Error("IMEI must contain 14 to 16 digits.");
  const digits = imei.slice(0, 15);
  let sum = 0;
  for (let i = 0; i < digits.length - 1; i++) {
    let n = Number(digits[i]);
    if (i % 2 === 1) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
  }
  const checkDigit = (10 - (sum % 10)) % 10;
  return { imei: digits, tac: digits.slice(0, 8), serialNumber: digits.slice(8, 14), suppliedCheckDigit: digits[14], calculatedCheckDigit: checkDigit, checksumValid: Number(digits[14]) === checkDigit };
}

export function parseVehiclePlate(input: string) {
  const plate = input.toUpperCase().replace(/[\\s-]/g, "");
  const match = plate.match(/^([A-Z]{2})(\\d{1,2})([A-Z]{1,3})(\\d{1,4})$/);
  if (!match) throw new Error("Expected a plate in a format such as RJ14CV0002.");
  return { normalized: plate, stateCode: match[1], districtCode: match[2], series: match[3], number: match[4], formatValid: true };
}

export function calculateIpv4Subnet(input: string) {
  const [address, prefixText] = input.split("/");
  const parts = address.split(".").map(Number);
  const prefix = Number(prefixText);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255) || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new Error("Use a valid IPv4 CIDR, for example 192.168.1.42/24.");
  }
  const ip = parts.reduce((acc, n) => ((acc << 8) | n) >>> 0, 0);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (ip & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  const toIp = (n: number) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
  return { address, prefix, subnetMask: toIp(mask), networkAddress: toIp(network), broadcastAddress: toIp(broadcast), totalAddresses: 2 ** (32 - prefix), usableHosts: prefix >= 31 ? 2 ** (32 - prefix) : Math.max(0, 2 ** (32 - prefix) - 2) };
}

export function parseUpiUri(input: string) {
  const raw = input.trim();
  const uri = raw.startsWith("upi://") ? raw : "upi://pay?pa=" + encodeURIComponent(raw);
  let parsed: URL;
  try { parsed = new URL(uri); } catch { throw new Error("Enter a valid UPI ID or UPI payment URI."); }
  const params = parsed.searchParams;
  const payeeAddress = params.get("pa") || raw;
  if (!/^[A-Za-z0-9._-]{2,256}@[A-Za-z0-9.-]{2,64}$/.test(payeeAddress)) throw new Error("UPI ID format is invalid.");
  return { payeeAddress, payeeName: params.get("pn"), transactionNote: params.get("tn"), currency: params.get("cu") || "INR", amount: params.get("am") };
}
