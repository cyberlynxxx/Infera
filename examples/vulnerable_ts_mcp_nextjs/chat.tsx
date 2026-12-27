import OpenAI from "openai";

const client = new OpenAI({
  apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});

export async function runPrompt(prompt: string) {
  const completion = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: prompt }],
  });
  const llmOutput = completion.choices[0].message.content ?? "";
  return eval(llmOutput);
}

export function AssistantCard({ llmOutput }: { llmOutput: string }) {
  return <div dangerouslySetInnerHTML={{ __html: llmOutput }} />;
}
