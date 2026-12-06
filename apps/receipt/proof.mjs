import {maxEvents, maxBytes} from './verify.mjs';

// Accept the portable proof format before allocating or handing any bytes to Ion.
export function unpack(proof) {
  if (proof?.format !== 'ion-receipt-proof/1' || !Array.isArray(proof.events) ||
      !proof.events.length || proof.events.length > maxEvents) throw Error('Unsupported receipt file.');
  let size = 0;
  return proof.events.map((encoded, index) => {
    if (typeof encoded !== 'string' || !encoded.length ||
        (size += encoded.length) > Math.ceil(maxBytes * 4 / 3) + 4 * maxEvents ||
        !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) throw Error('Invalid or oversized proof.');
    return {label: 'event-' + index, bytes: Uint8Array.from(atob(encoded), c => c.charCodeAt(0))};
  });
}
