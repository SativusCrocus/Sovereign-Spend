import { copyFileSync, mkdirSync, statSync } from 'node:fs';
import { dirname } from 'node:path';

const files = [
  'index.html', 'check-v1.mjs', 'protocol.json', '.well-known/agent.json', 'llms.txt', 'app.js', 'styles.css', 'sanitizer.js',
  'assets/mark.svg', 'assets/stack.svg', 'assets/OFL.txt',
  'assets/Inter_400Regular.woff', 'assets/Inter_700Bold.woff',
  'media/launch.mp4', 'media/walkthrough.mp4'
];
for (const file of files) {
  if (!statSync('web/' + file).size) throw Error('Empty asset ' + file);
  mkdirSync(dirname('public/' + file), {recursive:true});
  copyFileSync('web/' + file, 'public/' + file);
}
console.log('Published ' + files.length + ' static files');
