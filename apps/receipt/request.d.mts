export interface TransferRequest {
  v: 1;
  receiver: string;
  name: string;
  payid: string;
  ref: string;
  cents: number;
}
export function newRequest(input: { receiver: string; name: string; payid: string; amount: string }): TransferRequest;
export function parseLink(url: string): TransferRequest | null;
export function requestLink(request: TransferRequest, base: string): string;
export function formatAmount(cents: number): string;
export function readAmount(value: string, allowZero?: boolean): number;
export function signedText(request: TransferRequest, options?: {previous: string; cents: number}): Promise<string>;

export function senderText(request: TransferRequest): Promise<string>;
