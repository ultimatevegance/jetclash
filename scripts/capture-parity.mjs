// Regenerate the recorded corpus against an unmodified Clash Verge Rev checkout.
// Node 24+ is needed only to update tests, never to run JetClash.
import {pathToFileURL} from "node:url";
import {resolve} from "node:path";
import {writeFileSync} from "node:fs";

if (!process.argv[2]) throw new Error("Pass the path to clash-verge-rev");
const load = name => import(pathToFileURL(resolve(process.argv[2], `src/utils/${name}.ts`)));
const {classifyDelay, compareByDelay} = await load("delay");
const {compileStringMatcher} = await load("search-matcher");
const {resolveDisplayedMixedPort} = await load("mixed-port");
const {default: traffic} = await load("parse-traffic");
const series = [-3, -2, -1, 0, 1, 9, 10, 21, 100, 999, 5000, 9999, 10000, 100000, 100001, 2 ** 53 + 2];
const delays = [10, 5000, 10000].flatMap(timeout => series.map(delay =>
  [delay, timeout, classifyDelay(delay, timeout), series.toSorted((a,b) => compareByDelay(a,b,timeout)).indexOf(delay)]));
const ports = [{}, {live:null}, {live:0,selected:3128},{live:1.5,merge:1},
  {live:99999,runtime:-1,selected:65535}, {merge:7890}, {runtime:8080,selected:8888},
  {live:3789,runtime:2,selected:3,merge:4},{selected:3,merge:4},{merge:"80"}]
  .map(input => [input,resolveDisplayedMixedPort(input)]);
const queries = ["", "TW", "hk (1)", "a.b", "^tw", "[", "日本", "\\d+", "foo(?=bar)"];
const options = [{}, {matchCase:true}, {matchWholeWord:true}, {useRegularExpression:true},
  {matchCase:true, useRegularExpression:true}];
const content = ["TW Hk (1)", "tw 🇹🇼", "a.b 日本", "foobar", "tw-A10", "🏠", "["];
const searches = queries.flatMap(query => options.map(option => {
  const {matcher,isValid} = compileStringMatcher(query,option);
  return [query, option, isValid, content.map(matcher)];
}));
const sizes = [0,1,2,10,15,123,999,1000,1023,1024,1408,6578,102400,2**20-1,2**20,
  2**30,2**40,2**50,2**53+2,2**60].map(n => [n,traffic(n)]);
writeFileSync(new URL("../tests/reference.json",import.meta.url),
  JSON.stringify({delays,ports,content,searches,sizes})+"\n");
console.log(`${delays.length} delays, ${ports.length} ports, ${searches.length * content.length} searches, ${sizes.length} byte counts`);
