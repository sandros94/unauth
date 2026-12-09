export interface ThreadView {
  id: string;
  name: string;
  place: string;
}

export interface ChannelView {
  id: string;
  name: string;
  category?: string;
  place: string;
  threads: ThreadView[];
}

export interface ServerView {
  id: string;
  name: string;
  place: string;
  categories: { id: string; name: string }[];
  channels: ChannelView[];
}

export interface Message {
  id: string;
  author: string;
  name: string;
  text: string;
  at: number;
  reactions: Record<string, string[]>;
}
