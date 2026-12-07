import type {TransferRequest} from "./request.mjs";
export interface ReceiptProof {format:"ion-receipt-proof/1"; events:string[]}
export function unpack(proof:ReceiptProof):{label:string;bytes:Uint8Array}[];
export function signedReceiptLink(request:TransferRequest,proof:ReceiptProof,base:string):string|null;
