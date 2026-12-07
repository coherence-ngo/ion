declare module "*/receipt/network/asks.mjs" {
  export function askText(data: {network:string;title:string;details:string;contact:string;cents:number}): string;
  export function updateText(data: {network:string;ask:string;note:string;source:string|null}): string;
}
