// The local operator tools and web server share the same durable review queue.
import {DatabaseSync} from 'node:sqlite';
import {fileURLToPath} from 'node:url';
import {readFileSync} from 'node:fs';
export function database() {
  const db=new DatabaseSync(process.env.RECEIPT_DIRECTORY_DB || fileURLToPath(new URL('../.receipt-directory.sqlite',import.meta.url)));
  db.exec(readFileSync(new URL('schema.sql',import.meta.url),'utf8'));
  db.exec(readFileSync(new URL('review.sql',import.meta.url),'utf8'));
  return db;
}
export function binding(db) {
  return {prepare(sql){const query=db.prepare(sql);
    return {bind(...params){return {all:()=>({results:query.all(...params)}),first:()=>query.get(...params),run:()=>query.run(...params)};}};
  }};
}
