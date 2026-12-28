const queue = [];

export async function sendLink(to, path, token) {
  queue.push({ to, text: `${process.env.PUBLIC_URL}${path}?token=${token}` });
}
