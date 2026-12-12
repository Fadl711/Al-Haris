from html.parser import HTMLParser

class TagChecker(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack = []
        self.errors = []
        self.views = []

    def handle_starttag(self, tag, attrs):
        attr_dict = dict(attrs)
        tag_id = attr_dict.get('id', '')
        tag_class = attr_dict.get('class', '')
        if 'page-view' in tag_class:
            self.views.append(tag_id)
        
        # void elements
        if tag in ['img', 'input', 'br', 'hr', 'meta', 'link']:
            return
        self.stack.append((tag, self.getpos(), tag_id))

    def handle_endtag(self, tag):
        if tag in ['img', 'input', 'br', 'hr', 'meta', 'link']:
            return
        if not self.stack:
            self.errors.append(f"Unexpected closing tag </{tag}> at line {self.getpos()[0]}")
            return
        last_tag, pos, tag_id = self.stack.pop()
        if last_tag != tag:
            self.errors.append(f"Mismatched tag: expected </{last_tag}> (opened at line {pos[0]} id='{tag_id}'), found </{tag}> at line {self.getpos()[0]}")

with open('mobile_web/index.html', 'r', encoding='utf-8') as f:
    content = f.read()

checker = TagChecker()
checker.feed(content)
print("Found Views:", checker.views)
print("Errors Count:", len(checker.errors))
for err in checker.errors[:10]:
    print("  -", err)
print("Remaining unclosed stack count:", len(checker.stack))
for t, pos, tid in checker.stack[-10:]:
    print(f"  - Unclosed <{t}> (id='{tid}') at line {pos[0]}")
