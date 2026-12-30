'use strict';

// 看守 — 抓惡意連結、記警告、把人帶出去。
// 看守不說話：頻道裡的警告和私訊通知由「典獄長」的帳號發出（只用 REST，
// 不另外登入典獄長）。典獄長不在那個伺服器、或在那個頻道沒權限時，
// 改由看守發一則括號旁白。看守自己只會留下「（已處決一名共犯）」這類旁白。

require('dotenv').config();
const fs = require('node:fs');
const path = require('node:path');
const dotenv = require('dotenv');
const {
  Client,
  GatewayIntentBits,
  PermissionFlagsBits,
  EmbedBuilder,
  ActionRowBuilder,
  ButtonBuilder,
  ButtonStyle,
  SlashCommandBuilder,
  ChannelType,
  InteractionContextType,
  MessageFlags,
  REST,
  Routes,
} = require('discord.js');
const config = require('./config.json');
const { scanMessage } = require('./lib/urlScanner');
const { getGuildConfig, setGuildConfig } = require('./lib/guildStore');
const { login } = require('./lib/login');

const LIMIT = config.warningsBeforeKick;
const EPHEMERAL = MessageFlags.Ephemeral;
const NO_PING = { parse: [] };

const client = new Client({
  // GuildMembers 不需要：message.member（權限、身分組、kick()）是跟著訊息一起來的。
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMessages,
    GatewayIntentBits.MessageContent,
  ],
});

// --- 典獄長代言 -----------------------------------------------------------------
function loadWardenToken() {
  const file = process.env.WARDEN_ENV;
  if (!file) return null;
  try {
    return dotenv.parse(fs.readFileSync(file)).DISCORD_TOKEN || null;
  } catch {
    return null;
  }
}
const wardenToken = loadWardenToken();
const wardenRest = wardenToken ? new REST({ version: '10' }).setToken(wardenToken) : null;
let wardenUserId = null;

// 回傳 true 代表典獄長發出去了；false 就要由看守補旁白。
async function wardenSay(channelId, content, mentionUserIds = []) {
  if (!wardenRest) return false;
  try {
    await wardenRest.post(Routes.channelMessages(channelId), {
      body: { content, allowed_mentions: { parse: [], users: mentionUserIds } },
    });
    return true;
  } catch {
    return false;
  }
}

async function wardenDm(userId, content) {
  if (!wardenRest) return false;
  try {
    const dm = await wardenRest.post(Routes.userChannels(), { body: { recipient_id: userId } });
    await wardenRest.post(Routes.channelMessages(dm.id), { body: { content } });
    return true;
  } catch {
    return false;
  }
}

async function wardenInGuild(guild) {
  if (!wardenUserId) return false;
  try {
    await guild.members.fetch(wardenUserId);
    return true;
  } catch {
    return false;
  }
}

// 先讓典獄長說；不行的話看守發旁白。
async function announce(channel, wardenText, guardText, userId) {
  if (await wardenSay(channel.id, wardenText, [userId])) return;
  await channel.send({ content: guardText, allowedMentions: { parse: [], users: [userId] } }).catch(() => {});
}

async function notifyDm(user, wardenText, guardText) {
  if (await wardenDm(user.id, wardenText)) return;
  await user.send(guardText).catch(() => {});
}

// --- 警告次數（存在 state.json，重開也還在） -------------------------------------
const statePath = path.join(__dirname, 'state.json');
function loadState() {
  try {
    return JSON.parse(fs.readFileSync(statePath, 'utf8'));
  } catch {
    return {};
  }
}
function getWarnings(state, guildId, userId) {
  return state[guildId]?.[userId]?.warnings ?? 0;
}
function setWarnings(guildId, userId, n) {
  const state = loadState();
  state[guildId] ??= {};
  if (n > 0) {
    state[guildId][userId] = { warnings: n };
  } else {
    delete state[guildId][userId];
    if (Object.keys(state[guildId]).length === 0) delete state[guildId];
  }
  fs.writeFileSync(statePath, JSON.stringify(state, null, 2));
}

// --- 小工具 -------------------------------------------------------------------
function isExempt(member) {
  if (!member) return false;
  const p = member.permissions;
  if (
    p.has(PermissionFlagsBits.Administrator) ||
    p.has(PermissionFlagsBits.KickMembers) ||
    p.has(PermissionFlagsBits.BanMembers) ||
    p.has(PermissionFlagsBits.ManageGuild)
  ) {
    return true;
  }
  return config.exemptRoleIds.some((id) => member.roles.cache.has(id));
}

const REASON_TEXT = {
  blocklist: '在封鎖清單上',
  'blocklist-after-resolve': '短網址展開後在封鎖清單上',
  'scam-keyword': '網址含有詐騙關鍵字（免費 Nitro、禮物之類）',
  'punycode-homograph': '用相似字元偽裝的網域',
  'ip-host': '直接用 IP 位址的網址',
  'unresolvable-shortener': '查不到真正去向的短網址',
};
function reasonText(code = '') {
  if (code.startsWith('impersonation:typosquat:')) {
    return `故意拼錯的 ${code.split(':')[2]} 仿冒網域`;
  }
  if (code.startsWith('impersonation:')) return `仿冒 ${code.split(':')[1]} 的網域`;
  return REASON_TEXT[code] || code;
}

function resolveLogChannelId(guildId) {
  return getGuildConfig(guildId).logChannelId || '';
}

async function logAction(guild, embed, components) {
  const logChannelId = resolveLogChannelId(guild.id);
  if (!logChannelId) return;
  try {
    const ch = await guild.channels.fetch(logChannelId);
    if (ch?.isTextBased()) await ch.send({ embeds: [embed], components: components ?? [] });
  } catch {
    /* 記錄失敗不能影響執法 */
  }
}

function pardonRow(userId) {
  return new ActionRowBuilder().addComponents(
    new ButtonBuilder()
      .setCustomId(`pardon:${userId}`)
      .setLabel('解除一次警告')
      .setEmoji('♻️')
      .setStyle(ButtonStyle.Secondary)
  );
}

const scanOpts = {
  whitelist: config.whitelistDomains,
  blockDomains: config.extraBlockDomains,
};

// --- 巡邏 ---------------------------------------------------------------------
client.on('messageCreate', async (message) => {
  try {
    if (!message.guild || message.author.bot || !message.member) return;
    if (isExempt(message.member)) return;

    const finding = await scanMessage(message.content, scanOpts);
    if (finding.level === 'clean') return;

    const guildId = message.guild.id;
    const userId = message.author.id;
    const why = reasonText(finding.reason);

    await message.delete().catch(() => {});

    if (finding.level === 'malicious') {
      setWarnings(guildId, userId, 0);
      const ok = await execute(message, '貼出惡意連結', why);
      if (ok) {
        await logAction(
          message.guild,
          new EmbedBuilder()
            .setColor(0xe24b4a)
            .setTitle('🔒 看守｜處決紀錄')
            .setDescription('偵測到**確認惡意的連結**：已刪除訊息並踢出。')
            .addFields(
              { name: '成員', value: `${message.author} (${userId})` },
              { name: '判定', value: why },
              { name: '網址', value: `\`${(finding.finalUrl || finding.url || '').slice(0, 300)}\`` }
            )
            .setTimestamp()
        );
      }
      return;
    }

    // 可疑 → 記警告
    const state = loadState();
    const next = getWarnings(state, guildId, userId) + 1;
    if (next >= LIMIT) {
      setWarnings(guildId, userId, 0);
      const ok = await execute(message, `可疑連結累積 ${LIMIT} 次`, why);
      if (ok) {
        await logAction(
          message.guild,
          new EmbedBuilder()
            .setColor(0xe24b4a)
            .setTitle('🔒 看守｜處決紀錄')
            .setDescription(`可疑連結警告滿 **${LIMIT}** 次：已刪除訊息並踢出。`)
            .addFields(
              { name: '成員', value: `${message.author} (${userId})` },
              { name: '最後一次的判定', value: why }
            )
            .setTimestamp()
        );
      }
      return;
    }

    setWarnings(guildId, userId, next);
    await announce(
      message.channel,
      `那個……${message.author}，您貼的連結被判定為可疑，已經沒收了。這是第 **${next}/${LIMIT}** 次警告……滿 ${LIMIT} 次的話，就請看守帶您出去了。可以的話……請不要再增加我的工作量。`,
      `（看守沒收了 ${message.author} 貼的可疑連結，在名冊上記了一筆：**${next}/${LIMIT}**）`,
      userId
    );
    await notifyDm(
      message.author,
      `那個……您在「${message.guild.name}」貼的連結被判定為可疑（${why}），已經沒收了。\n` +
        `目前是 **${next}/${LIMIT}** 次警告……滿 ${LIMIT} 次會交給看守處理，還請多留意。`,
      `（你在「${message.guild.name}」貼的可疑連結被看守沒收了。目前警告 ${next}/${LIMIT}，滿 ${LIMIT} 次會被帶出伺服器。）`
    );
    await logAction(
      message.guild,
      new EmbedBuilder()
        .setColor(0xfab219)
        .setTitle('⚠️ 看守｜警告紀錄')
        .setDescription(`可疑連結：已刪除訊息並記警告（${next}/${LIMIT}）。`)
        .addFields(
          { name: '成員', value: `${message.author} (${userId})` },
          { name: '判定', value: why }
        )
        .setTimestamp(),
      [pardonRow(userId)]
    );
  } catch (err) {
    console.error('巡邏出錯：', err);
  }
});

// 踢出。成功回傳 true；失敗會在記錄頻道留一筆「無法處決」。
async function execute(message, reason, why) {
  const guildName = message.guild.name;
  // 踢之前先通知（踢完就沒有共同伺服器，典獄長私訊不到了）
  await notifyDm(
    message.author,
    `那個……您在「${guildName}」因為${reason}（${why}），已經由看守帶出去了。如果是誤判……請找那邊的管理員申訴。手續很麻煩，還請見諒。`,
    `（你因為${reason}，被看守押出了「${guildName}」。如果是誤判，請聯繫那個伺服器的管理員。）`
  );
  try {
    await message.member.kick(`${reason}：${why}`);
  } catch (err) {
    console.error('踢出失敗：', err.message);
    await logAction(
      message.guild,
      new EmbedBuilder()
        .setColor(0x888780)
        .setTitle('⛓️ 看守｜無法處決')
        .setDescription(
          `偵測到違規，但帶不走（看守沒有「踢出成員」權限，或對方的身分組比看守高）。\n原因：${reason}（${why}）`
        )
        .addFields({ name: '成員', value: `${message.author} (${message.author.id})` })
        .setTimestamp()
    );
    return false;
  }
  await message.channel.send({ content: '（已處決一名共犯）', allowedMentions: NO_PING }).catch(() => {});
  return true;
}

// --- 指令 ---------------------------------------------------------------------
function canManageWarnings(member) {
  const p = member?.permissions;
  return Boolean(
    p &&
      (p.has(PermissionFlagsBits.KickMembers) ||
        p.has(PermissionFlagsBits.Administrator) ||
        p.has(PermissionFlagsBits.ManageGuild))
  );
}
function canManageGuild(member) {
  const p = member?.permissions;
  return Boolean(p && (p.has(PermissionFlagsBits.ManageGuild) || p.has(PermissionFlagsBits.Administrator)));
}

const warningsCommand = new SlashCommandBuilder()
  .setName('warnings')
  .setDescription('查看或調整成員的可疑連結警告（需要踢出成員權限）')
  .setDefaultMemberPermissions(PermissionFlagsBits.KickMembers)
  .setContexts(InteractionContextType.Guild)
  .addSubcommand((s) =>
    s
      .setName('view')
      .setDescription('查看某成員目前的警告次數')
      .addUserOption((o) => o.setName('member').setDescription('要查詢的成員').setRequired(true))
  )
  .addSubcommand((s) =>
    s
      .setName('clear')
      .setDescription('清除某成員的所有警告')
      .addUserOption((o) => o.setName('member').setDescription('要清除的成員').setRequired(true))
  )
  .addSubcommand((s) =>
    s
      .setName('remove')
      .setDescription('扣除某成員一次警告')
      .addUserOption((o) => o.setName('member').setDescription('要扣除的成員').setRequired(true))
  );

const setupCommand = new SlashCommandBuilder()
  .setName('guard-setup')
  .setDescription('看守的設定（需要管理伺服器權限）')
  .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild)
  .setContexts(InteractionContextType.Guild)
  .addSubcommand((s) =>
    s
      .setName('log')
      .setDescription('設定警告和處決紀錄要送到哪個頻道')
      .addChannelOption((o) =>
        o
          .setName('頻道')
          .setDescription('記錄頻道（建議只有管理員看得到）')
          .addChannelTypes(ChannelType.GuildText)
          .setRequired(true)
      )
  )
  .addSubcommand((s) => s.setName('log-off').setDescription('不再送出警告和處決紀錄'))
  .addSubcommand((s) => s.setName('status').setDescription('查看看守在這個伺服器的設定和權限'));

async function registerCommands() {
  try {
    await client.application.commands.set([warningsCommand.toJSON(), setupCommand.toJSON()]);
    console.log('已註冊斜線指令：/warnings /guard-setup');
  } catch (err) {
    console.error('註冊指令失敗：', err.message);
  }
}

function permissionLines(guild) {
  const me = guild.members.me;
  const mark = (flag) => (me?.permissions.has(flag) ? '✅' : '❌');
  return `踢出成員 ${mark(PermissionFlagsBits.KickMembers)}　管理訊息 ${mark(PermissionFlagsBits.ManageMessages)}`;
}

client.on('interactionCreate', async (interaction) => {
  try {
    if (!interaction.inGuild()) return;

    if (interaction.isButton() && interaction.customId.startsWith('pardon:')) {
      if (!canManageWarnings(interaction.member)) {
        return interaction.reply({ content: '（看守搖搖頭。只有能踢出成員的管理員可以解除警告）', flags: EPHEMERAL });
      }
      const userId = interaction.customId.split(':')[1];
      const current = getWarnings(loadState(), interaction.guildId, userId);
      const next = Math.max(0, current - 1);
      setWarnings(interaction.guildId, userId, next);
      return interaction.reply({
        content: `（${interaction.user} 讓看守在名冊上劃掉了 <@${userId}> 的一次警告：${current} → ${next}）`,
        allowedMentions: NO_PING,
      });
    }

    if (!interaction.isChatInputCommand()) return;

    if (interaction.commandName === 'warnings') {
      if (!canManageWarnings(interaction.member)) {
        return interaction.reply({ content: '（看守搖搖頭。你需要「踢出成員」權限）', flags: EPHEMERAL });
      }
      const target = interaction.options.getUser('member', true);
      const current = getWarnings(loadState(), interaction.guildId, target.id);
      const sub = interaction.options.getSubcommand();

      if (sub === 'view') {
        return interaction.reply({
          content: `（看守翻開名冊：${target} 目前有 **${current}/${LIMIT}** 次警告）`,
          flags: EPHEMERAL,
          allowedMentions: NO_PING,
        });
      }
      if (sub === 'clear') {
        setWarnings(interaction.guildId, target.id, 0);
        return interaction.reply({
          content: `（看守把 ${target} 的警告全部劃掉了：${current} → 0）`,
          allowedMentions: NO_PING,
        });
      }
      if (sub === 'remove') {
        const next = Math.max(0, current - 1);
        setWarnings(interaction.guildId, target.id, next);
        return interaction.reply({
          content: `（看守劃掉了 ${target} 的一次警告：${current} → ${next}）`,
          allowedMentions: NO_PING,
        });
      }
    }

    if (interaction.commandName === 'guard-setup') {
      if (!canManageGuild(interaction.member)) {
        return interaction.reply({ content: '（看守搖搖頭。你需要「管理伺服器」權限）', flags: EPHEMERAL });
      }
      const sub = interaction.options.getSubcommand();

      if (sub === 'log') {
        const channel = interaction.options.getChannel('頻道', true);
        const me = interaction.guild.members.me;
        const perms = channel.permissionsFor(me);
        const need = [
          [PermissionFlagsBits.ViewChannel, '檢視頻道'],
          [PermissionFlagsBits.SendMessages, '發送訊息'],
          [PermissionFlagsBits.EmbedLinks, '嵌入連結'],
        ];
        const missing = need.filter(([flag]) => !perms?.has(flag)).map(([, name]) => name);
        if (missing.length) {
          return interaction.reply({
            content: `（看守在 ${channel} 沒有「${missing.join('、')}」權限，送不了紀錄。先調整頻道權限再設定一次）`,
            flags: EPHEMERAL,
          });
        }
        setGuildConfig(interaction.guildId, { logChannelId: channel.id });
        return interaction.reply({
          content: `（看守點點頭。之後的警告和處決紀錄會送到 ${channel}）\n權限：${permissionLines(interaction.guild)}`,
          flags: EPHEMERAL,
        });
      }

      if (sub === 'log-off') {
        setGuildConfig(interaction.guildId, { logChannelId: '' });
        return interaction.reply({
          content: '（看守點點頭。之後不再送出紀錄，巡邏照常）',
          flags: EPHEMERAL,
        });
      }

      if (sub === 'status') {
        await interaction.deferReply({ flags: EPHEMERAL });
        const logId = resolveLogChannelId(interaction.guildId);
        const warden = await wardenInGuild(interaction.guild);
        return interaction.editReply(
          '（看守遞上一張紙條）\n' +
            `記錄頻道：${logId ? `<#${logId}>` : '未設定（用 `/guard-setup log` 設定）'}\n` +
            `典獄長：${warden ? '在這個伺服器，警告由典獄長宣布' : '不在這個伺服器，警告改由看守的旁白顯示'}\n` +
            `權限：${permissionLines(interaction.guild)}\n` +
            `警告上限：${LIMIT} 次（確認惡意的連結會直接踢出）`
        );
      }
    }
  } catch (err) {
    console.error('互動處理出錯：', err);
  }
});

client.once('clientReady', async () => {
  console.log(`看守 已登入：${client.user.tag}`);
  if (wardenRest) {
    try {
      wardenUserId = (await wardenRest.get(Routes.user())).id;
      console.log(`典獄長代言：已連上（${wardenUserId}）`);
    } catch (err) {
      console.error('典獄長代言：讀不到典獄長帳號，警告會改用看守旁白：', err.message);
    }
  } else {
    console.log('典獄長代言：沒有設定 WARDEN_ENV，警告會改用看守旁白');
  }
  await registerCommands();
});

client.on('error', (err) => console.error('Discord client 錯誤：', err));
process.on('unhandledRejection', (err) => console.error('未處理的 Promise 錯誤：', err));

login(client, process.env.DISCORD_TOKEN);
