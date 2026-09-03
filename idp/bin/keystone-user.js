#!/usr/bin/env node
/**
 * Manage the local users file.
 *
 *   node bin/keystone-user.js list
 *   node bin/keystone-user.js add <username> [--email x] [--name "X Y"] [--email-verified]
 *   node bin/keystone-user.js passwd <username>
 *   node bin/keystone-user.js remove <username>
 *
 * Passwords are read from the KEYSTONE_NEW_PASSWORD environment variable, or
 * prompted for with echo off. They are never taken from argv, which would put
 * them in the shell history and the process list.
 */
import { createInterface } from 'node:readline';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  addUser,
  readUsersFile,
  removeUser,
  setPassword,
  writeUsersFile,
} from '../src/user-store.js';

const here = dirname(fileURLToPath(import.meta.url));
const usersFile = process.env.USERS_FILE || join(here, '..', 'config', 'users.json');

function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    if (!argv[i].startsWith('--')) continue;
    const key = argv[i].slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith('--')) {
      flags[key] = true;
    } else {
      flags[key] = next;
      i++;
    }
  }
  return flags;
}

// Erase the line and park the cursor at column 0.
const CLEAR_LINE = '\x1b[2K\x1b[200D';

async function promptSecret(label) {
  if (process.env.KEYSTONE_NEW_PASSWORD) return process.env.KEYSTONE_NEW_PASSWORD;
  if (!process.stdin.isTTY) {
    throw new Error('Set KEYSTONE_NEW_PASSWORD when stdin is not a terminal.');
  }
  const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
  // Redraw an empty line on every keystroke so the password is never echoed.
  const onData = () => rl.output.write(CLEAR_LINE);
  process.stdout.write(`${label}: `);
  rl.input.on('data', onData);
  try {
    return await new Promise((resolve) => rl.question('', resolve));
  } finally {
    rl.input.off('data', onData);
    rl.close();
    process.stdout.write(String.fromCharCode(10));
  }
}

const [command, username, ...rest] = process.argv.slice(2);
const flags = parseFlags(rest);

try {
  const users = await readUsersFile(usersFile);

  switch (command) {
    case 'list': {
      if (users.length === 0) {
        console.log('(no users)');
        break;
      }
      for (const user of users) {
        const own = user.password_hash ? 'own hash' : 'KEYSTONE_DEMO_PASSWORD';
        console.log(`${user.username.padEnd(20)} ${String(user.email || '').padEnd(30)} ${own}`);
      }
      break;
    }

    case 'add': {
      if (!username) throw new Error('Usage: add <username>');
      const password = await promptSecret(`Password for ${username}`);
      await writeUsersFile(usersFile, addUser(users, {
        username,
        password,
        email: typeof flags.email === 'string' ? flags.email : undefined,
        name: typeof flags.name === 'string' ? flags.name : undefined,
        emailVerified: Boolean(flags['email-verified']),
      }));
      console.log(`Added ${username}.`);
      break;
    }

    case 'passwd': {
      if (!username) throw new Error('Usage: passwd <username>');
      const password = await promptSecret(`New password for ${username}`);
      await writeUsersFile(usersFile, setPassword(users, username, password));
      console.log(`Updated the password for ${username}.`);
      break;
    }

    case 'remove': {
      if (!username) throw new Error('Usage: remove <username>');
      await writeUsersFile(usersFile, removeUser(users, username));
      console.log(`Removed ${username}.`);
      break;
    }

    default:
      console.error('Usage: keystone-user.js <list|add|passwd|remove> [username] [flags]');
      process.exit(2);
  }
} catch (err) {
  console.error(`error: ${err.message}`);
  process.exit(1);
}
