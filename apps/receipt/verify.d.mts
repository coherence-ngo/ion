import type {TransferRequest} from "./request.mjs";
export interface InspectedReceipt {
  receiptIds:string[]; currentId:string; originalId:string; cents:number; status:"received"|"corrected";
  sharedRecords:{title:string;excerpt:string;extra:boolean;readable:boolean;details?:Record<string,unknown>}[];
}
export function verifyReconstructedReceipt(projection:unknown,request:TransferRequest,inputs:{label:string;bytes:Uint8Array}[],options:{includeSharing:true;includeHistory:true}):Promise<InspectedReceipt>;
